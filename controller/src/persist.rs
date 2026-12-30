use crate::{StateKey, StateStore, StateUpdate, Version};
use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const CLICKHOUSE_DEFAULT_PORT: u16 = 8123;
const CHUNK_CRLF_LEN: usize = 2;
const PERSIST_BATCH_SIZE: usize = 4096;
const MIN_PERSIST_INTERVAL_MS: u64 = 100;

fn parse_url(url: &str) -> Result<(String, u16), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("clickhouse_url must start with http://")?;
    let hostport = rest.split('/').next().unwrap_or(rest);
    // Handle [::1]:port bracket notation (IPv6 literals)
    if let Some(stripped) = hostport.strip_prefix('[') {
        if let Some(close) = stripped.find(']') {
            let host = &stripped[..close];
            let port_str = &stripped[close + 1..];
            let port = port_str
                .strip_prefix(':').map_or_else(|| CLICKHOUSE_DEFAULT_PORT.to_string(), std::string::ToString::to_string)
                .parse()
                .map_err(|_| "bad port")?;
            return Ok((host.to_string(), port));
        }
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) => Ok((h.to_string(), p.parse().map_err(|_| "bad port")?)),
        None => Ok((hostport.to_string(), CLICKHOUSE_DEFAULT_PORT)),
    }
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("truncated chunk header")?;
        let line = std::str::from_utf8(&data[..line_end]).map_err(|_| "bad chunk header")?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "bad chunk size")?;
        data = &data[line_end + CHUNK_CRLF_LEN..];
        if size == 0 {
            break;
        }
        let body_end = size.checked_add(CHUNK_CRLF_LEN).ok_or("chunk size overflow")?;
        if data.len() < body_end {
            return Err("truncated chunk body".into());
        }
        if &data[size..body_end] != b"\r\n" {
            return Err("missing chunk terminator".into());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[body_end..];
    }
    Ok(out)
}

pub(crate) async fn clickhouse_post(url: &str, body: &str) -> Result<String, String> {
    let (host, port) = parse_url(url)?;
    let mut tcp = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| format!("clickhouse connect: {e}"))?;
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tcp.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("clickhouse write: {e}"))?;
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw)
        .await
        .map_err(|e| format!("clickhouse read: {e}"))?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("bad clickhouse http response")?;
    let headers = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body_bytes = &raw[split + 4..];
    let decoded = if headers.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    let text = String::from_utf8_lossy(&decoded).to_string();
    if status != 200 {
        return Err(format!("clickhouse status {status}: {}", text.trim()));
    }
    Ok(text)
}

fn as_u64_flex(v: Option<&Value>) -> Option<u64> {
    match v? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn apply_loaded_row(store: &StateStore, row: &Value, now_ms: u64) -> bool {
    let kind = row.get("kind").and_then(Value::as_str).unwrap_or("");
    let k1 = row.get("k1").and_then(Value::as_str).unwrap_or("").to_string();
    let k2 = row.get("k2").and_then(Value::as_str).unwrap_or("").to_string();
    let key = match kind {
        "user_field" => StateKey::UserField { client: k1, field: k2 },
        "pmk" => StateKey::Pmk { client: k1, pmkid: k2 },
        _ => return false,
    };
    let expires_at_ms = as_u64_flex(row.get("expires_at_ms"));
    if expires_at_ms.is_some_and(|exp| exp <= now_ms) {
        return false;
    }
    let value_s = row.get("value").and_then(Value::as_str).unwrap_or("null");
    let value: Value = serde_json::from_str(value_s).unwrap_or(Value::Null);
    let update = StateUpdate {
        key,
        value,
        version: Version {
            timestamp_ms: as_u64_flex(row.get("version_ts")).unwrap_or(0),
            controller_id: row
                .get("version_controller")
                .and_then(Value::as_str)
                .unwrap_or("")
                .into(),
            seq: as_u64_flex(row.get("version_seq")).unwrap_or(0),
        },
        expires_at_ms,
    };
    store.apply_remote(update);
    true
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn load_state(url: &str, store: &StateStore) -> Result<usize, String> {
    let query = "SELECT kind, k1, k2, value, version_ts, version_controller, version_seq, expires_at_ms \
                 FROM wavetail.state \
                 ORDER BY kind, k1, k2, version_ts DESC, version_controller DESC, version_seq DESC \
                 LIMIT 1 BY kind, k1, k2 FORMAT JSONEachRow";
    let text = clickhouse_post(url, query).await?;
    let now = crate::now_ms();
    let mut loaded = 0usize;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let row: Value = serde_json::from_str(line).map_err(|e| format!("state row json: {e}"))?;
        if apply_loaded_row(store, &row, now) {
            loaded += 1;
        }
    }
    store.request_crypto_resync();
    store.clear_persist_dirty();
    store.mark_clean();
    Ok(loaded)
}

async fn flush_updates(url: &str, updates: &[crate::TypedStateUpdate]) -> Result<usize, String> {
    let mut body = String::from(
        "INSERT INTO wavetail.state (kind,k1,k2,value,version_ts,version_controller,version_seq,expires_at_ms) FORMAT JSONEachRow\n",
    );
    for u in updates {
        let (kind, k1, k2) = match &u.key {
            StateKey::UserField { client, field } => ("user_field", client.as_str(), field.as_str()),
            StateKey::Pmk { client, pmkid } => ("pmk", client.as_str(), pmkid.as_str()),
        };
        let value = serde_json::to_string(&u.value.to_json()).unwrap_or_else(|_| "null".to_string());
        let row = serde_json::json!({
            "kind": kind,
            "k1": k1,
            "k2": k2,
            "value": value,
            "version_ts": u.version.timestamp_ms,
            "version_controller": u.version.controller_id.as_ref(),
            "version_seq": u.version.seq,
            "expires_at_ms": u.expires_at_ms,
        });
        body.push_str(&row.to_string());
        body.push('\n');
    }
    clickhouse_post(url, &body).await?;
    Ok(updates.len())
}

/// Flush only changed keys since the previous flush. Pending entries are
/// requeued on failure so the next interval retries them without losing state.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn flush_state(url: &str, store: &StateStore) -> Result<usize, String> {
    const MAX_BATCHES: usize = 64;
    let mut total = 0usize;
    for _ in 0..MAX_BATCHES {
        let updates = store.drain_persist_dirty(PERSIST_BATCH_SIZE);
        if updates.is_empty() {
            return Ok(total);
        }
        if let Err(e) = flush_updates(url, &updates).await {
            store.requeue_persist_dirty(updates);
            return Err(e);
        }
        total += updates.len();
    }
    Ok(total)
}

pub async fn persistence_loop(url: String, store: std::sync::Arc<StateStore>, interval_ms: u64) {
    let mut tick = tokio::time::interval(Duration::from_millis(interval_ms.max(MIN_PERSIST_INTERVAL_MS)));
    loop {
        tick.tick().await;
        if store.has_persist_dirty() {
            if let Err(e) = flush_state(&url, &store).await {
                eprintln!("state flush error: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_chunked_http_body() {
        let raw = b"4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw).unwrap(), b"{\"a\":1}");
    }

    #[test]
    fn decode_chunked_rejects_truncated_or_unterminated_chunks() {
        assert!(decode_chunked(b"4\r\n{\"a\"").is_err());
        assert!(decode_chunked(b"4\r\n{\"a\"XY").is_err());
        assert!(decode_chunked(b"ffffffffffffffff\r\n").is_err());
    }

    #[test]
    fn parses_urls_and_uint64_forms() {
        assert_eq!(parse_url("http://127.0.0.1:8123").unwrap(), ("127.0.0.1".into(), 8123));
        assert_eq!(parse_url("http://[::1]:8123").unwrap(), ("::1".into(), 8123));
        assert_eq!(parse_url("http://[::1]").unwrap(), ("::1".into(), 8123));
        assert_eq!(as_u64_flex(Some(&serde_json::json!(42))), Some(42));
        assert_eq!(as_u64_flex(Some(&serde_json::json!("18446744073709551615"))), Some(u64::MAX));
        assert_eq!(as_u64_flex(Some(&serde_json::Value::Null)), None);
    }
}

#[cfg(test)]
mod roundtrip_tests {
    use super::*;
    use crate::{StateKey, StateStore};

    fn clickhouse_url() -> Option<String> {
        std::env::var("WAVETAIL_TEST_CLICKHOUSE").ok()
    }

    #[test]
    fn expired_state_rows_are_skipped_but_cleared_tombstones_load() {
        let store = StateStore::new("reload");
        let now = crate::now_ms();
        let live = serde_json::json!({
            "kind": "user_field", "k1": "ap:ap1", "k2": "ap_info",
            "value": "{\"ok\":true}", "version_ts": now, "version_controller": "c0",
            "version_seq": 1, "expires_at_ms": now + 60_000,
        });
        let expired = serde_json::json!({
            "kind": "user_field", "k1": "ap:ap1", "k2": "old",
            "value": "1", "version_ts": now, "version_controller": "c0",
            "version_seq": 2, "expires_at_ms": now - 1,
        });
        let tombstone = serde_json::json!({
            "kind": "user_field", "k1": "02:00:00:00:00:01", "k2": "session_reset",
            "value": "null", "version_ts": now + 10, "version_controller": "c0",
            "version_seq": 3, "expires_at_ms": null,
        });
        assert!(apply_loaded_row(&store, &live, now));
        assert!(!apply_loaded_row(&store, &expired, now),
                "expired rows must not occupy the DashMap");
        assert!(apply_loaded_row(&store, &tombstone, now));
        assert!(store.get(
            &StateKey::UserField { client: "ap:ap1".into(), field: "old".into() }, now
        ).is_none());
        assert_eq!(
            store.get(
                &StateKey::UserField {
                    client: "02:00:00:00:00:01".into(),
                    field: "session_reset".into(),
                },
                now,
            ),
            Some(Value::Null),
            "null tombstones without expiry must load to clear old state"
        );
    }

    #[tokio::test]
    async fn flush_and_load_round_trip() {
        let Some(url) = clickhouse_url() else {
            eprintln!("skipping: set WAVETAIL_TEST_CLICKHOUSE to run");
            return;
        };
        let store = std::sync::Arc::new(StateStore::new("test-ctl"));
        let key = StateKey::UserField { client: "rt:aa".into(), field: "ap".into() };
        store.set_local(key.clone(), serde_json::json!("ap-rt"), None);
        flush_state(&url, &store).await.expect("flush");

        let store2 = std::sync::Arc::new(StateStore::new("test-ctl2"));
        let loaded = load_state(&url, &store2).await.expect("load");
        assert!(loaded > 0);
        assert_eq!(store2.get(&key, crate::now_ms()), Some(serde_json::json!("ap-rt")));
    }

    /// A tiny TCP server that answers `status` to the first HTTP request
    /// (and keeps the connection closed after), so `clickhouse_post`'s
    /// response handling can be exercised against real sockets.
    async fn serve_once(status_line: &'static str, body: &'static str) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let _ = sock.read(&mut buf).await; // request (content discarded)
            let resp = format!("{status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        });
        addr
    }

    async fn serve_capture() -> (std::net::SocketAddr, tokio::sync::oneshot::Receiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 65536];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
            let _ = tx.send(req);
        });
        (addr, rx)
    }

    #[test]
    fn dirty_tracking_is_enabled_by_default() {
        let store = StateStore::new("persist-default");
        let key = StateKey::UserField { client: "pd:on".into(), field: "ap".into() };
        store.set_local(key, serde_json::json!("v1"), None);
        assert!(store.has_persist_dirty());
    }

    #[test]
    fn dirty_queue_drains_keys_across_all_shards() {
        const KEYS: usize = 128;
        let store = StateStore::new("persist-shards");
        for i in 0..KEYS {
            store.set_local(
                StateKey::UserField {
                    client: format!("ps:{i:03}"),
                    field: "ap".into(),
                },
                serde_json::json!(i),
                None,
            );
        }
        let drained = store.drain_persist_dirty(KEYS * 2);
        assert_eq!(drained.len(), KEYS);
        assert!(!store.has_persist_dirty());
    }

    #[tokio::test]
    async fn flush_state_only_sends_dirty_keys() {
        let store = std::sync::Arc::new(StateStore::new("persist-dirty"));
        let old_key = StateKey::UserField { client: "pd:old".into(), field: "ap".into() };
        let new_key = StateKey::UserField { client: "pd:new".into(), field: "ap".into() };
        store.set_local(old_key.clone(), serde_json::json!("ap-old"), None);
        let (addr, _rx) = serve_capture().await;
        assert_eq!(flush_state(&format!("http://{addr}"), &store).await.unwrap(), 1);

        // Repeated updates to the same key coalesce to one row; previously
        // flushed keys are not re-sent.
        store.set_local(new_key.clone(), serde_json::json!("v1"), None);
        store.set_local(new_key.clone(), serde_json::json!("v2"), None);
        let (addr, rx) = serve_capture().await;
        assert_eq!(flush_state(&format!("http://{addr}"), &store).await.unwrap(), 1);
        let req = rx.await.unwrap();
        let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
        assert!(body.contains("pd:new"), "dirty key missing: {body}");
        assert!(body.contains("v2"), "latest coalesced value missing: {body}");
        assert!(!body.contains("pd:old"), "unchanged key re-sent: {body}");
        assert!(!store.has_persist_dirty(), "flush must drain dirty set");
    }

    #[tokio::test]
    async fn flush_fails_cleanly_on_bad_status_and_connection_refused() {
        // Connection refused: must return Err, not panic.
        let dead = "http://127.0.0.1:1";
        let store = std::sync::Arc::new(StateStore::new("persist-err"));
        store.set_local(
            StateKey::UserField { client: "pe:01".into(), field: "ap".into() },
            serde_json::json!("ap1"), None,
        );
        let err = flush_state(dead, &store).await.unwrap_err();
        assert!(err.contains("connect") || err.contains("refused"), "{err}");

        // HTTP 500 with an error body: Err carrying the status and body.
        let addr = serve_once("HTTP/1.1 500 Internal Server Error", "code: 62").await;
        let err = flush_state(&format!("http://{addr}"), &store).await.unwrap_err();
        assert!(err.contains("500"), "{err}");
        assert!(err.contains("code: 62"), "error body surfaced for diagnostics: {err}");

        // A good response still flushes (state unchanged by the failures —
        // the retry loop's job, but the data must never be lost).
        let addr = serve_once("HTTP/1.1 200 OK", "").await;
        let n = flush_state(&format!("http://{addr}"), &store).await.expect("flush ok");
        assert_eq!(n, 1);
    }
}
