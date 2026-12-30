//! Small mTLS HTTP client used by the separate `wavetail-ui` process to talk to
//! the controller API. Only the endpoints needed by the UI are exposed here.
//!
//! Protocol references: RFC 3986 §3 (URI authority/host/port), RFC 6749
//! §3.1.2/§4.1.3/§10.1 (OAuth/OIDC HTTP requests), RFC 7515 §5 (JWS
//! verification input), and RFC 7230-style HTTP/1.1 header syntax.

use serde_json::Value;
use std::path::Path;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

const MAX_CONTROLLER_HEADER: usize = 64 * 1024;
const DEFAULT_HTTPS_PORT: u16 = 443;
const DEFAULT_HTTP_PORT: u16 = 80;
const MAX_CONTROLLER_BODY: usize = 64 * 1024 * 1024;
const CONTROLLER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub struct RemoteController {
    host: String,
    port: u16,
    host_header: String,
    server_name: String,
    connector: TlsConnector,
    /// Optional `Authorization: Bearer` value (API-key clients).
    auth: Option<String>,
}

/// Parse an HTTPS URL authority into host/port/Host header/SNI name
/// (RFC 3986 §3.2; reject whitespace/control injection).
fn parse_https_url(url: &str) -> Result<(String, u16, String, String), String> {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL contains whitespace or control characters".into());
    }
    let rest = url.strip_prefix("https://").ok_or("controller_url must start with https://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let hostport = &rest[..end];
    if hostport.is_empty() {
        return Err("URL missing host".into());
    }
    if let Some(stripped) = hostport.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']').ok_or("bad IPv6 controller_url")?;
        if host.is_empty() {
            return Err("URL missing host".into());
        }
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "bad port")?,
            None if tail.is_empty() => DEFAULT_HTTPS_PORT,
            None => return Err("bad IPv6 controller_url".into()),
        };
        return Ok((host.to_string(), port, format!("[{host}]:{port}"), host.to_string()));
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => {
            let port = p.parse::<u16>().map_err(|_| "bad port")?;
            Ok((h.to_string(), port, format!("{h}:{port}"), h.to_string()))
        }
        Some(_) => Err("URL missing host".into()),
        None => Ok((hostport.to_string(), DEFAULT_HTTPS_PORT, format!("{hostport}:{DEFAULT_HTTPS_PORT}"), hostport.to_string())),
    }
}

impl RemoteController {
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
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
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn new_api_key(api_url: &str, ca: &Path, api_key: &str) -> Result<Self, String> {
        validate_http_header("Authorization", &format!("Bearer {api_key}"))?;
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

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, String), String> {
        let body_bytes = body.map(std::string::ToString::to_string).unwrap_or_default();
        let (status, _content_type, bytes) = tokio::time::timeout(
            CONTROLLER_TIMEOUT,
            self.send_request(method, path, body_bytes.as_bytes(), "application/json"),
        )
        .await
        .map_err(|_| "controller request timed out".to_string())??;
        Ok((status, String::from_utf8_lossy(&bytes).to_string()))
    }

    /// Raw request/response used by the UI proxy. Preserves status,
    /// Content-Type and body bytes (including SVG responses).
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub async fn raw_request(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        content_type: &str,
    ) -> Result<(u16, String, Vec<u8>), String> {
        tokio::time::timeout(
            CONTROLLER_TIMEOUT,
            self.send_request(method, path, body, content_type),
        )
        .await
        .map_err(|_| "controller request timed out".to_string())?
    }

    async fn send_request(
        &self,
        method: &str,
        path: &str,
        body_bytes: &[u8],
        content_type: &str,
    ) -> Result<(u16, String, Vec<u8>), String> {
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
        let auth = self.auth.as_ref().map(|a| format!("Authorization: {a}\r\n")).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\n{auth}Content-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.host_header,
            body_bytes.len()
        );
        tls.write_all(req.as_bytes()).await.map_err(|e| format!("controller write: {e}"))?;
        tls.write_all(body_bytes).await.map_err(|e| format!("controller write: {e}"))?;
        tls.flush().await.map_err(|e| format!("controller flush: {e}"))?;
        let mut resp = Vec::new();
        let header_end = loop {
            if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if resp.len() > MAX_CONTROLLER_HEADER {
                return Err("controller response headers too large".into());
            }
            let mut chunk = [0u8; 4096];
            let n = tls.read(&mut chunk).await.map_err(|e| format!("controller read: {e}"))?;
            if n == 0 {
                return Err("controller read: unexpected eof in headers".into());
            }
            resp.extend_from_slice(&chunk[..n]);
        };
        if header_end > MAX_CONTROLLER_HEADER {
            return Err("controller response headers too large".into());
        }
        let header_text = String::from_utf8_lossy(&resp[..header_end]).to_string();
        let status = header_text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let mut content_length: Option<usize> = None;
        let mut content_type_resp = String::new();
        let mut chunked = false;
        for line in header_text.lines() {
            let Some((k, v)) = line.split_once(':') else { continue; };
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                let n = v.parse::<usize>().map_err(|_| "controller invalid Content-Length".to_string())?;
                if let Some(prev) = content_length {
                    if prev != n {
                        return Err("controller conflicting Content-Length headers".into());
                    }
                }
                content_length = Some(n);
            } else if k.eq_ignore_ascii_case("content-type") {
                content_type_resp = v.to_string();
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                if v.to_ascii_lowercase().split(',').any(|c| c.trim() == "chunked") {
                    chunked = true;
                } else {
                    return Err(format!("controller unsupported Transfer-Encoding '{v}'"));
                }
            }
        }
        if chunked {
            return Err("controller chunked response is not supported".into());
        }
        let mut body_buf = resp[header_end + 4..].to_vec();
        if body_buf.len() > MAX_CONTROLLER_BODY {
            return Err("controller response body too large".into());
        }
        if let Some(content_length) = content_length {
            if content_length > MAX_CONTROLLER_BODY {
                return Err("controller response body too large".into());
            }
            while body_buf.len() < content_length {
                let mut chunk = [0u8; 4096];
                let n = tls.read(&mut chunk).await.map_err(|e| format!("controller read: {e}"))?;
                if n == 0 {
                    break;
                }
                if body_buf.len().saturating_add(n) > MAX_CONTROLLER_BODY {
                    return Err("controller response body too large".into());
                }
                body_buf.extend_from_slice(&chunk[..n]);
            }
            if body_buf.len() < content_length {
                return Err("controller response body truncated".into());
            }
            body_buf.truncate(content_length);
        } else {
            loop {
                let mut chunk = [0u8; 4096];
                let n = tls.read(&mut chunk).await.map_err(|e| format!("controller read: {e}"))?;
                if n == 0 {
                    break;
                }
                if body_buf.len().saturating_add(n) > MAX_CONTROLLER_BODY {
                    return Err("controller response body too large".into());
                }
                body_buf.extend_from_slice(&chunk[..n]);
            }
        }
        Ok((status, content_type_resp, body_buf))
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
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

const MAX_HTTP_HEADER: usize = 64 * 1024;
const MAX_HTTP_BODY: usize = 2 * 1024 * 1024;
const HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

pub struct HttpClient {
    connector: Option<TlsConnector>,
}

/// Parse an HTTP(S) URL into TLS flag/host/port/authority/path
/// (RFC 3986 §3/§4.2; OIDC discovery/token/userinfo endpoints).
fn parse_http_url(url: &str) -> Result<(bool, String, u16, String, String), String> {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL contains whitespace or control characters".into());
    }
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("URL must start with http:// or https://".into());
    };
    let end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let hostport = &rest[..end];
    if hostport.is_empty() {
        return Err("URL missing host".into());
    }
    let path = if end == rest.len() {
        "/".to_string()
    } else if rest.as_bytes()[end] == b'?' {
        format!("/{}", &rest[end..])
    } else {
        rest[end..].to_string()
    };
    if let Some(stripped) = hostport.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']').ok_or("bad IPv6 URL")?;
        if host.is_empty() {
            return Err("URL missing host".into());
        }
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "bad port")?,
            None if tail.is_empty() => if tls { DEFAULT_HTTPS_PORT } else { DEFAULT_HTTP_PORT },
            None => return Err("bad IPv6 URL".into()),
        };
        Ok((tls, host.to_string(), port, format!("[{host}]:{port}"), path))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => {
                if h.is_empty() {
                    return Err("URL missing host".into());
                }
                Ok((tls, h.to_string(), p.parse::<u16>().map_err(|_| "bad port")?, hostport.to_string(), path))
            }
            None => Ok((tls, hostport.to_string(), if tls { 443 } else { 80 }, hostport.to_string(), path)),
        }
    }
}

/// Validate HTTP header name/value against header injection (HTTP/1.1
/// token syntax and no CR/LF/control characters; RFC 7230 §3.2).
fn validate_http_header(name: &str, value: &str) -> Result<(), String> {
    if name.is_empty()
        || !name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
        })
    {
        return Err("invalid HTTP header name".into());
    }
    if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err(format!("invalid HTTP header value for {name}"));
    }
    Ok(())
}

async fn read_http_line<R: AsyncBufRead + Unpin>(reader: &mut R, max: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().await.map_err(|e| format!("HTTP read: {e}"))?;
        if buf.is_empty() {
            return Err("HTTP unexpected eof".into());
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            out.extend_from_slice(&buf[..=pos]);
            reader.consume(pos + 1);
            if out.len() > max {
                return Err("HTTP header line too large".into());
            }
            return Ok(out);
        }
        let n = buf.len();
        out.extend_from_slice(buf);
        reader.consume(n);
        if out.len() > max {
            return Err("HTTP header line too large".into());
        }
    }
}

impl HttpClient {
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn new(ca_file: Option<&std::path::Path>) -> Result<Self, String> {
        let default_ca = std::path::Path::new("/etc/ssl/certs/ca-certificates.crt");
        let ca = match ca_file {
            Some(p) => {
                if !p.exists() {
                    return Err(format!("CA certificate file {} does not exist", p.display()));
                }
                Some(p)
            }
            None => default_ca.exists().then_some(default_ca),
        };
        let connector = if let Some(ca) = ca {
            let cfg = crate::transport::public_client_config(ca)?;
            Some(TlsConnector::from(cfg))
        } else {
            None
        };
        Ok(Self { connector })
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub async fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<(u16, String), String> {
        tokio::time::timeout(HTTP_TIMEOUT, self.request_inner(method, url, headers, body))
            .await
            .map_err(|_| "HTTP request timed out".to_string())?
    }

    async fn request_inner(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<(u16, String), String> {
        for (name, value) in headers {
            validate_http_header(name, value)?;
        }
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

        let mut reader = BufReader::new(stream);
        let (status, response_headers) = loop {
            let mut total = 0usize;
            let mut status = None;
            let mut response_headers: Vec<(String, String)> = Vec::new();
            loop {
                let line = read_http_line(&mut reader, MAX_HTTP_HEADER).await?;
                total += line.len();
                if total > MAX_HTTP_HEADER {
                    return Err("HTTP headers too large".into());
                }
                let trimmed = line
                    .strip_suffix(b"\r\n")
                    .or_else(|| line.strip_suffix(b"\n"))
                    .unwrap_or(&line);
                if trimmed.is_empty() {
                    break;
                }
                let text = String::from_utf8_lossy(trimmed);
                if status.is_none() {
                    let code = text
                        .split_whitespace()
                        .nth(1)
                        .and_then(|s| s.parse::<u16>().ok())
                        .ok_or("invalid HTTP status line")?;
                    status = Some(code);
                } else if let Some((k, v)) = text.split_once(':') {
                    response_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                }
            }
            let status = status.ok_or("empty HTTP response")?;
            if (100..200).contains(&status) && status != 101 {
                continue;
            }
            break (status, response_headers);
        };

        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        for (k, v) in &response_headers {
            if k == "content-length" {
                let n = v.parse::<usize>().map_err(|_| "invalid Content-Length".to_string())?;
                if let Some(prev) = content_length {
                    if prev != n {
                        return Err("conflicting Content-Length headers".into());
                    }
                }
                content_length = Some(n);
            } else if k == "transfer-encoding" {
                if v.to_ascii_lowercase().split(',').any(|c| c.trim() == "chunked") {
                    chunked = true;
                } else {
                    return Err(format!("unsupported Transfer-Encoding '{v}'"));
                }
            }
        }
        if let Some(n) = content_length {
            if n > MAX_HTTP_BODY {
                return Err("HTTP response body too large".into());
            }
        }

        let body_bytes = if chunked {
            let mut out = Vec::new();
            loop {
                let line = read_http_line(&mut reader, 1024).await?;
                let text = String::from_utf8_lossy(&line);
                let size_text = text
                    .trim_end_matches(['\r', '\n'])
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim();
                let size = usize::from_str_radix(size_text, 16)
                    .map_err(|_| "invalid chunk size".to_string())?;
                if size == 0 {
                    loop {
                        let trailer = read_http_line(&mut reader, MAX_HTTP_HEADER).await?;
                        if trailer == b"\r\n" || trailer == b"\n" {
                            break;
                        }
                    }
                    break;
                }
                if out.len().saturating_add(size) > MAX_HTTP_BODY {
                    return Err("HTTP response body too large".into());
                }
                let mut chunk = vec![0u8; size];
                reader.read_exact(&mut chunk).await.map_err(|e| format!("HTTP read: {e}"))?;
                out.extend_from_slice(&chunk);
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await.map_err(|e| format!("HTTP read: {e}"))?;
                if &crlf != b"\r\n" {
                    return Err("invalid chunk terminator".into());
                }
            }
            out
        } else if let Some(n) = content_length {
            let mut out = vec![0u8; n];
            reader.read_exact(&mut out).await.map_err(|e| format!("HTTP read: {e}"))?;
            out
        } else {
            let mut out = Vec::new();
            loop {
                let mut buf = [0u8; 8192];
                let n = reader.read(&mut buf).await.map_err(|e| format!("HTTP read: {e}"))?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > MAX_HTTP_BODY {
                    return Err("HTTP response body too large".into());
                }
                out.extend_from_slice(&buf[..n]);
            }
            out
        };
        let text = String::from_utf8_lossy(&body_bytes).to_string();
        Ok((status, text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn one_shot_server(response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn http_client_reads_content_length_and_chunked_responses() {
        let url = one_shot_server(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}".to_vec(),
        ).await;
        let client = HttpClient::new(None).unwrap();
        let (status, body) = client.request("GET", &format!("{url}/x"), &[], None).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "{\"ok\":true}");

        let url = one_shot_server(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec(),
        ).await;
        let (status, body) = client.request("GET", &format!("{url}/x"), &[], None).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "hello world");
    }

    #[test]
    fn http_header_validation_rejects_crlf_injection() {
        assert!(validate_http_header("Authorization", "Bearer abc").is_ok());
        assert!(validate_http_header("X-Test", "a\r\nX-Evil: 1").is_err());
        assert!(validate_http_header("Bad Name", "v").is_err());
        assert!(validate_http_header("X-Test", "bad\u{7f}").is_err());
    }

    #[tokio::test]
    async fn http_client_rejects_oversized_body_and_missing_ca_file() {
        let url = one_shot_server(
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", MAX_HTTP_BODY + 1).into_bytes(),
        ).await;
        let client = HttpClient::new(None).unwrap();
        let err = client.request("GET", &format!("{url}/x"), &[], None).await.unwrap_err();
        assert!(err.contains("too large"), "{err}");

        let err = HttpClient::new(Some(std::path::Path::new("/nonexistent/ca.pem"))).err().unwrap();
        assert!(err.contains("does not exist"), "{err}");
    }
}
