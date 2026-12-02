//! Klien HTTP minimal untuk MCP (Model Context Protocol) transport "Streamable HTTP".
//! Dijalankan di backend Rust agar frontend WebView bebas dari batasan CORS.

use std::io::{BufRead, BufReader, Read};
use std::time::Duration;

use serde::Serialize;

const MAX_BODY_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct McpHttpResponse {
    pub status: u16,
    pub session_id: Option<String>,
    /// Pesan JSON-RPC mentah. Respon `application/json` berisi satu elemen,
    /// respon `text/event-stream` berisi satu elemen per event `data:`.
    pub messages: Vec<String>,
}

/// Baca stream SSE baris per baris dan berhenti segera setelah respon JSON-RPC
/// dengan `id` yang diminta diterima (server tidak selalu menutup stream).
fn read_sse_until_response<R: Read>(
    reader: R,
    wanted_id: Option<&serde_json::Value>,
) -> Result<Vec<String>, String> {
    let mut events = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut lines = BufReader::new(reader).lines();
    loop {
        let line = match lines.next() {
            Some(Ok(l)) => l,
            Some(Err(e)) => {
                if events.is_empty() {
                    return Err(format!("Gagal membaca stream MCP: {e}"));
                }
                break;
            }
            None => break,
        };
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            if current.is_empty() {
                continue;
            }
            let data = current.join("\n");
            current.clear();
            let done = wanted_id.is_some_and(|id| is_response_for(&data, id));
            events.push(data);
            if done {
                return Ok(events);
            }
        } else if let Some(rest) = line.strip_prefix("data:") {
            current.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
        }
    }
    if !current.is_empty() {
        events.push(current.join("\n"));
    }
    Ok(events)
}

fn is_response_for(data: &str, id: &serde_json::Value) -> bool {
    let matches = |v: &serde_json::Value| {
        v.get("id") == Some(id) && (v.get("result").is_some() || v.get("error").is_some())
    };
    match serde_json::from_str::<serde_json::Value>(data) {
        Ok(serde_json::Value::Array(items)) => items.iter().any(matches),
        Ok(v) => matches(&v),
        Err(_) => false,
    }
}

#[cfg(test)]
/// Pisahkan stream SSE menjadi payload `data:` per event.
fn parse_sse(body: &str) -> Vec<String> {
    let mut events = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    for line in body.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            if !current.is_empty() {
                events.push(current.join("\n"));
                current.clear();
            }
        } else if let Some(rest) = line.strip_prefix("data:") {
            current.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    if !current.is_empty() {
        events.push(current.join("\n"));
    }
    events
}

pub fn post(
    url: &str,
    body: &str,
    session_id: Option<&str>,
    auth_token: Option<&str>,
    protocol_version: Option<&str>,
) -> Result<McpHttpResponse, String> {
    let url = url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("Alamat MCP harus diawali http:// atau https://".to_string());
    }

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .build();

    let mut req = agent
        .post(url)
        .set("Content-Type", "application/json")
        .set("Accept", "application/json, text/event-stream")
        .set("User-Agent", "Kotaromiyabi/1.0 (MCP client)");
    if let Some(sid) = session_id.filter(|s| !s.is_empty()) {
        req = req.set("Mcp-Session-Id", sid);
    }
    if let Some(ver) = protocol_version.filter(|s| !s.is_empty()) {
        req = req.set("MCP-Protocol-Version", ver);
    }
    if let Some(tok) = auth_token.map(str::trim).filter(|s| !s.is_empty()) {
        let value = if tok.to_ascii_lowercase().starts_with("bearer ") {
            tok.to_string()
        } else {
            format!("Bearer {tok}")
        };
        req = req.set("Authorization", &value);
    }

    let resp = match req.send_string(body) {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(ureq::Error::Transport(t)) => {
            return Err(format!("Tidak bisa terhubung ke MCP server: {t}"));
        }
    };

    let status = resp.status();
    let session_id = resp.header("mcp-session-id").map(str::to_string);
    let content_type = resp.content_type().to_ascii_lowercase();

    let reader = resp.into_reader().take(MAX_BODY_BYTES);
    let messages = if content_type.contains("text/event-stream") {
        let wanted_id = serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v.get("id").cloned());
        read_sse_until_response(reader, wanted_id.as_ref())?
    } else {
        let mut text = String::new();
        BufReader::new(reader)
            .read_to_string(&mut text)
            .map_err(|e| format!("Gagal membaca respon MCP: {e}"))?;
        if text.trim().is_empty() {
            Vec::new()
        } else {
            vec![text]
        }
    };

    Ok(McpHttpResponse {
        status,
        session_id,
        messages,
    })
}

#[cfg(test)]
mod tests {
    use super::{parse_sse, read_sse_until_response};

    #[test]
    fn sse_multiple_events() {
        let body = "event: message\ndata: {\"a\":1}\n\nid: 2\ndata: {\"b\":\ndata: 2}\n\n";
        assert_eq!(parse_sse(body), vec!["{\"a\":1}", "{\"b\":\n2}"]);
    }

    #[test]
    fn sse_stops_at_matching_response() {
        let body = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n\
                    data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n\
                    data: {\"never\":\"read\"}\n\n";
        let id = serde_json::json!(7);
        let events = read_sse_until_response(body.as_bytes(), Some(&id)).unwrap();
        assert_eq!(events.len(), 2);
    }
}
