//! RFC 5424 formatting/parsing and nonblocking syslog-TLS forwarder helpers.
//!
//! Protocol references: RFC 5424 §6.1-§6.4 (message length, HEADER/PRI/
//! VERSION/TIMESTAMP/HOSTNAME/APP-NAME/PROCID/MSGID/STRUCTURED-DATA/MSG),
//! §6.2.1 (facility/severity PRI), and RFC 5425 §4.2 (TLS transport framing).

use serde::Deserialize;
use std::path::Path;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

/// Connect to a syslog-TLS receiver with certificate/hostname verification
/// (RFC 5425 §3/§4: syslog over TLS, certificate-verified peer).
/// Client cert/key are optional (mutual TLS when both are supplied).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn connect_tls(
    host: &str,
    port: u16,
    ca: Option<&Path>,
    cert: Option<&Path>,
    key: Option<&Path>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let ca_path = ca.unwrap_or(Path::new("/etc/ssl/certs/ca-certificates.crt"));
    let tls = if let (Some(cert), Some(key)) = (cert, key) {
        crate::transport::client_config(cert, key, ca_path)?
    } else {
        crate::transport::public_client_config(ca_path)?
    };
    let connector = TlsConnector::from(tls);
    let tcp = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        TcpStream::connect((host, port)),
    )
    .await
    .map_err(|_| "connect timeout".to_string())?
    .map_err(|e| e.to_string())?;
    let server = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    tokio::time::timeout(std::time::Duration::from_secs(5), connector.connect(server, tcp))
        .await
        .map_err(|_| "TLS handshake timeout".to_string())?
        .map_err(|e| e.to_string())
}

/// Write one already-formatted RFC 5424 record over an established TLS stream
/// (RFC 5425 §4.2 octet-counted/line-framed transport; newline delimited here).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn write_line<S: AsyncWriteExt + Unpin>(stream: &mut S, line: &str) -> std::io::Result<()> {
    stream.write_all(line.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await
}

/// Try to enqueue without blocking; returns false when the queue is full.
pub fn try_enqueue<T>(tx: &tokio::sync::mpsc::Sender<T>, msg: T) -> bool {
    tx.try_send(msg).is_ok()
}

/// Syslog facility codes used in PRI (RFC 5424 §6.2.1/Table 1; local0=16..local7=23).
#[must_use] pub fn facility_code(name: &str) -> u8 {
    match name {
        "kern" => 0, "user" => 1, "mail" => 2, "daemon" => 3, "auth" => 4,
        "syslog" => 5, "lpr" => 6, "news" => 7, "uucp" => 8, "cron" => 9,
        "authpriv" => 10, "ftp" => 11, "local1" => 17,
        "local2" => 18, "local3" => 19, "local4" => 20, "local5" => 21,
        "local6" => 22, "local7" => 23, _ => 16,
    }
}

/// Header field sanitizer: NILVALUE "-" when empty, otherwise PRINTUSASCII
/// (RFC 5424 §6.2.4-§6.2.7/§6.2.8: 33..126, non-ASCII replaced).
fn rfc5424_header_field(s: &str) -> String {
    if s.is_empty() {
        return "-".into();
    }
    s.chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '_' })
        .collect()
}

/// Convert Unix days since 1970-01-01 to a proleptic Gregorian date
/// (Howard Hinnant's civil-from-days algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// RFC 5424 §6.2.3 TIMESTAMP: RFC 3339 UTC `YYYY-MM-DDTHH:MM:SS.ffffffZ`,
/// or NILVALUE `-` when no clock value is available.
fn rfc5424_timestamp(ts_us: i64) -> String {
    if ts_us <= 0 {
        return "-".into();
    }
    let secs = ts_us / 1_000_000;
    let micros = ts_us % 1_000_000;
    let days = secs / 86_400;
    let sod = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z"
    )
}

/// Format one RFC 5424 message (RFC 5424 §6: <PRI>1 TIMESTAMP HOSTNAME
/// APP-NAME PROCID MSGID STRUCTURED-DATA MSG); NILVALUE "-" for absent
/// TIMESTAMP/PROCID/MSGID/STRUCTURED-DATA, CR/LF flattened in MSG.
#[must_use] pub fn format_rfc5424(ts_us: i64, hostname: &str, app: &str, facility: &str, severity: u8, msg: &str) -> String {
    let ts = rfc5424_timestamp(ts_us);
    let pri = facility_code(facility) * 8 + severity.min(7);
    format!(
        "<{pri}>1 {ts} {} {} - - - {}",
        rfc5424_header_field(hostname),
        rfc5424_header_field(app),
        msg.replace(['\r', '\n'], " "),
    )
}

#[derive(Debug, Deserialize)]
struct JournalLine {
    #[serde(rename = "MESSAGE")]
    message: Option<String>,
    #[serde(rename = "_HOSTNAME")]
    hostname: Option<String>,
    #[serde(rename = "SYSLOG_IDENTIFIER")]
    identifier: Option<String>,
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    ts_us: Option<String>,
    #[serde(rename = "PRIORITY")]
    priority: Option<String>,
}

/// Convert a journald JSON line (MESSAGE, _HOSTNAME, `SYSLOG_IDENTIFIER`,
/// __`REALTIME_TIMESTAMP`, PRIORITY) to RFC 5424, falling back to a plain
/// message with the default host/facility.
#[must_use] pub fn journal_to_syslog(line: &str, default_host: &str, facility: &str) -> String {
    if let Ok(j) = serde_json::from_str::<JournalLine>(line) {
        let ts = j.ts_us.and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
        let sev = j.priority.and_then(|s| s.parse::<u8>().ok()).unwrap_or(6);
        let host = j.hostname.unwrap_or_else(|| default_host.to_string());
        let app = j.identifier.unwrap_or_else(|| "wavetail".into());
        let msg = j.message.unwrap_or_default();
        format_rfc5424(ts, &host, &app, facility, sev, &msg)
    } else {
        format_rfc5424(0, default_host, "wavetail", facility, 6, line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_rfc5424_with_priority_and_sanitized_message() {
        let s = format_rfc5424(1_700_000_000_123_456, "controller0", "wavetail", "local0", 4, "line1\nline2");
        assert!(s.starts_with("<132>1 2023-11-14T22:13:20.123456Z controller0 wavetail - - - "));
        assert!(s.ends_with("line1 line2"));
    }

    #[tokio::test]
    async fn bounded_queue_drops_without_blocking() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(1);
        assert!(try_enqueue(&tx, "first".into()));
        assert!(!try_enqueue(&tx, "second".into()), "full queue must drop, not block");
        assert_eq!(rx.recv().await.as_deref(), Some("first"));
    }

    #[test]
    fn format_rfc5424_nilvalues_and_control_characters() {
        let s = format_rfc5424(0, "", "", "local0", 6, "hello café");
        assert!(s.starts_with("<134>1 - - - - - - hello café"), "{s}");
        let s = format_rfc5424(1_700_000_000_000_000, "bad host\x01", "app\x7f", "local0", 6, "ok");
        assert!(s.contains(" bad_host_ app_ - - - ok"), "{s}");
        let s = format_rfc5424(-5, "h", "a", "local0", 6, "m");
        assert!(s.starts_with("<134>1 - h a"), "{s}");
        // 2000-02-29T00:00:00Z (leap day) and 1970-01-01T00:00:01Z.
        assert_eq!(rfc5424_timestamp(951_782_400_000_000), "2000-02-29T00:00:00.000000Z");
        assert_eq!(rfc5424_timestamp(1_000_000), "1970-01-01T00:00:01.000000Z");
        assert_eq!(rfc5424_timestamp(0), "-");
    }

    #[test]
    fn parses_journal_json() {
        let line = r#"{"__REALTIME_TIMESTAMP":"1700000000123456","_HOSTNAME":"ctl0","SYSLOG_IDENTIFIER":"wavetail-controller","PRIORITY":"3","MESSAGE":"BFD down"}"#;
        let s = journal_to_syslog(line, "fallback", "local0");
        assert!(s.starts_with("<131>1 2023-11-14T22:13:20.123456Z ctl0 wavetail-controller - - - BFD down"));
        assert!(journal_to_syslog("plain text", "ctl0", "local0").contains("plain text"));
    }

    #[tokio::test]
    async fn tls_forwarder_rejects_wrong_hostname() {
        let dir = std::env::temp_dir().join(format!("wavetail-syslog-wronghost-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.crt");
        let ca_key = dir.join("ca.key");
        let cert = dir.join("server.crt");
        let key = dir.join("server.key");
        let csr = dir.join("server.csr");
        let ext = dir.join("server.ext");
        std::fs::write(&ext, "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n").unwrap();
        let s = |p: &std::path::Path| p.to_string_lossy().to_string();
        for cmd in [
            format!("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out {}", s(&ca_key)),
            format!("openssl req -x509 -new -key {} -subj /CN=wavetail-test-ca -days 1 -out {} -addext basicConstraints=critical,CA:TRUE", s(&ca_key), s(&ca)),
            format!("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out {}", s(&key)),
            format!("openssl req -new -key {} -subj /CN=localhost -out {}", s(&key), s(&csr)),
            format!("openssl x509 -req -in {} -CA {} -CAkey {} -set_serial 0x42 -days 1 -sha256 -extfile {} -out {}", s(&csr), s(&ca), s(&ca_key), s(&ext), s(&cert)),
        ] {
            let mut it = cmd.split_whitespace();
            let prog = it.next().unwrap();
            let mut c = std::process::Command::new(prog);
            for a in it { c.arg(a); }
            assert!(c.status().unwrap().success(), "{cmd}");
        }
        let server_cfg = crate::transport::ui_server_config(&cert, &key).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(tcp).await;
        });
        let err = connect_tls("127.0.0.1", port, Some(&ca), None, None).await;
        assert!(err.is_err(), "hostname mismatch must fail TLS verification: {err:?}");
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tls_forwarder_connects_verifies_and_writes() {
        use tokio::io::AsyncReadExt;
        let dir = std::env::temp_dir().join(format!("wavetail-syslog-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.crt");
        let ca_key = dir.join("ca.key");
        let cert = dir.join("server.crt");
        let key = dir.join("server.key");
        let csr = dir.join("server.csr");
        let ext = dir.join("server.ext");
        std::fs::write(&ext, "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n").unwrap();
        let run = |args: &[&str]| {
            let st = std::process::Command::new("openssl")
                .args(args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(st.success(), "openssl {args:?} failed");
        };
        run(&["req", "-x509", "-newkey", "rsa:2048", "-nodes",
              "-keyout", ca_key.to_str().unwrap(), "-out", ca.to_str().unwrap(),
              "-days", "1", "-subj", "/CN=wavetail-test-ca",
              "-addext", "basicConstraints=critical,CA:TRUE"]);
        run(&["req", "-newkey", "rsa:2048", "-nodes",
              "-keyout", key.to_str().unwrap(), "-out", csr.to_str().unwrap(),
              "-subj", "/CN=localhost"]);
        run(&["x509", "-req", "-in", csr.to_str().unwrap(),
              "-CA", ca.to_str().unwrap(), "-CAkey", ca_key.to_str().unwrap(),
              "-CAcreateserial", "-out", cert.to_str().unwrap(),
              "-days", "1", "-extfile", ext.to_str().unwrap()]);
        let server_cfg = crate::transport::ui_server_config(&cert, &key).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = vec![0u8; 512];
            let n = tls.read(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let mut stream = connect_tls("localhost", port, Some(&ca), None, None).await.unwrap();
        let line = format_rfc5424(1_700_000_000_000_000, "ctl0", "wavetail", "local0", 6, "hello");
        write_line(&mut stream, &line).await.unwrap();
        let got = server.await.unwrap();
        assert_eq!(got.trim_end(), line);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
