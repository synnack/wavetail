//! RFC 5424 formatting/parsing and nonblocking syslog-TLS forwarder helpers.

use serde::Deserialize;

pub fn facility_code(name: &str) -> u8 {
    match name {
        "kern" => 0, "user" => 1, "mail" => 2, "daemon" => 3, "auth" => 4,
        "syslog" => 5, "lpr" => 6, "news" => 7, "uucp" => 8, "cron" => 9,
        "authpriv" => 10, "ftp" => 11, "local0" => 16, "local1" => 17,
        "local2" => 18, "local3" => 19, "local4" => 20, "local5" => 21,
        "local6" => 22, "local7" => 23, _ => 16,
    }
}

pub fn format_rfc5424(ts_us: i64, hostname: &str, app: &str, facility: &str, severity: u8, msg: &str) -> String {
    let secs = ts_us / 1_000_000;
    let micros = (ts_us % 1_000_000).abs();
    let ts = format!("{secs}.{micros:06}Z");
    let pri = facility_code(facility) * 8 + severity.min(7);
    format!("<{pri}>1 {ts} {} {} - - - {}", hostname.replace(' ', "_"), app.replace(' ', "_"), msg.replace(['\r', '\n'], " "))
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

pub fn journal_to_syslog(line: &str, default_host: &str, facility: &str) -> String {
    if let Ok(j) = serde_json::from_str::<JournalLine>(line) {
        let ts = j.ts_us.and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
        let sev = j.priority.and_then(|s| s.parse::<u8>().ok()).unwrap_or(6);
        let host = j.hostname.unwrap_or_else(|| default_host.to_string());
        let app = j.identifier.unwrap_or_else(|| "wifictl".into());
        let msg = j.message.unwrap_or_default();
        format_rfc5424(ts, &host, &app, facility, sev, &msg)
    } else {
        format_rfc5424(0, default_host, "wifictl", facility, 6, line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_rfc5424_with_priority_and_sanitized_message() {
        let s = format_rfc5424(1_700_000_000_123456, "controller0", "wifictl", "local0", 4, "line1\nline2");
        assert!(s.starts_with("<132>1 1700000000.123456Z controller0 wifictl - - - "));
        assert!(s.ends_with("line1 line2"));
    }

    #[test]
    fn parses_journal_json() {
        let line = r#"{"__REALTIME_TIMESTAMP":"1700000000123456","_HOSTNAME":"ctl0","SYSLOG_IDENTIFIER":"wifictl-controller","PRIORITY":"3","MESSAGE":"BFD down"}"#;
        let s = journal_to_syslog(line, "fallback", "local0");
        assert!(s.starts_with("<131>1 1700000000.123456Z ctl0 wifictl-controller - - - BFD down"));
        assert!(journal_to_syslog("plain text", "ctl0", "local0").contains("plain text"));
    }
}
