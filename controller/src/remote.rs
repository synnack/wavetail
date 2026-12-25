//! Small mTLS HTTP client used by the separate `wifictl-ui` process to talk to
//! the controller API. Only the endpoints needed by the UI are exposed here.

use serde_json::Value;
use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

pub struct RemoteController {
    host: String,
    port: u16,
    host_header: String,
    server_name: String,
    connector: TlsConnector,
    /// Optional `Authorization: Bearer` value (API-key clients).
    auth: Option<String>,
}

fn parse_https_url(url: &str) -> Result<(String, u16, String, String), String> {
    let rest = url.strip_prefix("https://").ok_or("controller_url must start with https://")?;
    let hostport = rest.split('/').next().unwrap_or(rest);
    if let Some(stripped) = hostport.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']').ok_or("bad IPv6 controller_url")?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "bad port")?,
            None => 443,
        };
        return Ok((host.to_string(), port, format!("[{host}]:{port}"), host.to_string()));
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) => {
            let port = p.parse::<u16>().map_err(|_| "bad port")?;
            Ok((h.to_string(), port, format!("{h}:{port}"), h.to_string()))
        }
        None => Ok((hostport.to_string(), 443, format!("{hostport}:443"), hostport.to_string())),
    }
}

impl RemoteController {
    pub fn new(
        api_url: &str,
        cert: &Path,
        key: &Path,
        ca: &Path,
    ) -> Result<Self, String> {
        let (host, port, host_header, server_name) = parse_https_url(api_url)?;
        let cfg = crate::transport::client_config(cert, key, ca)?;
        Ok(Self {
            host,
            port,
            host_header,
            server_name,
            connector: TlsConnector::from(cfg),
            auth: None,
        })
    }

    /// Client authenticated by bearer API key instead of a certificate.
    pub fn new_api_key(api_url: &str, ca: &Path, api_key: &str) -> Result<Self, String> {
        let (host, port, host_header, server_name) = parse_https_url(api_url)?;
        let cfg = crate::transport::client_config_no_cert(ca)?;
        Ok(Self {
            host,
            port,
            host_header,
            server_name,
            connector: TlsConnector::from(cfg),
            auth: Some(format!("Bearer {api_key}")),
        })
    }

    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, String), String> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| format!("controller connect: {e}"))?;
        let server_name = ServerName::try_from(self.server_name.clone())
            .map_err(|e| format!("controller server name: {e}"))?;
        let mut tls = self
            .connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("controller TLS: {e}"))?;
        let body_bytes = body.map(|b| b.to_string()).unwrap_or_default();
        // Framed by Content-Length (no hang risk against a keep-alive
        // server); Connection: close keeps the server's one-shot path, this
        // client makes too few calls to profit from pooling.
        let auth = self.auth.as_ref().map(|a| format!("Authorization: {a}\r\n")).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_bytes}",
            self.host_header,
            body_bytes.len()
        );
        tls.write_all(req.as_bytes()).await.map_err(|e| format!("controller write: {e}"))?;
        tls.flush().await.map_err(|e| format!("controller flush: {e}"))?;
        let mut resp = Vec::new();
        // Read headers first, then the framed body.
        let header_end = loop {
            if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let mut chunk = [0u8; 4096];
            let n = tls.read(&mut chunk).await.map_err(|e| format!("controller read: {e}"))?;
            if n == 0 {
                return Err("controller read: unexpected eof in headers".into());
            }
            resp.extend_from_slice(&chunk[..n]);
        };
        let header_text = String::from_utf8_lossy(&resp[..header_end]).to_string();
        let status = header_text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let content_length = header_text
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        let mut body_buf = resp[header_end + 4..].to_vec();
        while body_buf.len() < content_length {
            let mut chunk = [0u8; 4096];
            let n = tls.read(&mut chunk).await.map_err(|e| format!("controller read: {e}"))?;
            if n == 0 {
                break; // server closed early; use what we have
            }
            body_buf.extend_from_slice(&chunk[..n]);
        }
        body_buf.truncate(content_length.max(body_buf.len()));
        let body = String::from_utf8_lossy(&body_buf).to_string();
        Ok((status, body))
    }

    pub async fn json(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let (status, text) = self.request(method, path, body).await?;
        if !(200..300).contains(&status) {
            return Err(format!("controller HTTP {status}: {}", text.trim()));
        }
        serde_json::from_str(&text).map_err(|e| format!("controller JSON: {e}"))
    }
}

// ---------------------------------------------------------------------------
// Public HTTPS/HTTP client for OIDC discovery/token/userinfo endpoints
// ---------------------------------------------------------------------------

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub struct HttpClient {
    connector: Option<TlsConnector>,
}

fn parse_http_url(url: &str) -> Result<(bool, String, u16, String, String), String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("URL must start with http:// or https://".into());
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    if let Some(stripped) = hostport.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']').ok_or("bad IPv6 URL")?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "bad port")?,
            None => if tls { 443 } else { 80 },
        };
        Ok((tls, host.to_string(), port, format!("[{host}]:{port}"), path))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => Ok((tls, h.to_string(), p.parse::<u16>().map_err(|_| "bad port")?, hostport.to_string(), path)),
            None => Ok((tls, hostport.to_string(), if tls { 443 } else { 80 }, hostport.to_string(), path)),
        }
    }
}

impl HttpClient {
    pub fn new(ca_file: Option<&std::path::Path>) -> Result<Self, String> {
        let default_ca = std::path::Path::new("/etc/ssl/certs/ca-certificates.crt");
        let ca = ca_file.filter(|p| p.exists()).or_else(|| default_ca.exists().then_some(default_ca));
        let connector = if let Some(ca) = ca {
            let cfg = crate::transport::public_client_config(ca)?;
            Some(TlsConnector::from(cfg))
        } else {
            None
        };
        Ok(Self { connector })
    }

    pub async fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<(u16, String), String> {
        let (tls, host, port, host_header, path) = parse_http_url(url)?;
        let tcp = TcpStream::connect((host.as_str(), port)).await.map_err(|e| format!("connect {host}:{port}: {e}"))?;
        let mut stream: Box<dyn AsyncStream> = if tls {
            let Some(connector) = &self.connector else { return Err("HTTPS requires a CA certificate file".into()); };
            let server_name = ServerName::try_from(host.clone()).map_err(|e| format!("server name: {e}"))?;
            let tls_stream = connector.connect(server_name, tcp).await.map_err(|e| format!("TLS: {e}"))?;
            Box::new(tls_stream)
        } else {
            Box::new(tcp)
        };
        let body_bytes = body.unwrap_or(&[]);
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nContent-Length: {}\r\n", body_bytes.len());
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        stream.write_all(body_bytes).await.map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp).await;
        let text = String::from_utf8_lossy(&resp).to_string();
        let status = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
        let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
        Ok((status, body))
    }
}
