//! Klien HTTP & OAuth 2.1 (PKCE + Dynamic Client Registration) untuk MCP
//! (Model Context Protocol) transport "Streamable HTTP".
//! Dijalankan di backend Rust agar bebas CORS dan dapat menangkap callback login browser lokal.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

const MAX_BODY_BYTES: u64 = 8 * 1024 * 1024;
const OAUTH_TIMEOUT_SECS: u64 = 180;

#[derive(Debug, Serialize)]
pub struct McpHttpResponse {
    pub status: u16,
    pub session_id: Option<String>,
    pub www_authenticate: Option<String>,
    /// Pesan JSON-RPC mentah. Respon `application/json` berisi satu elemen,
    /// respon `text/event-stream` berisi satu elemen per event `data:`.
    pub messages: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct McpOAuthResult {
    /// `"oauth"` bila token berhasil ditukar otomatis lewat OAuth 2.1 + PKCE,
    /// `"browser_only"` bila halaman login sudah dibuka di browser tanpa endpoint OAuth standar.
    pub mode: String,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub expires_in: Option<u64>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub token_endpoint: Option<String>,
    pub authorization_url: String,
}

#[derive(Debug, Serialize)]
pub struct McpTokenRefreshResult {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in: Option<u64>,
}

#[derive(Debug, Deserialize, Default)]
struct ProtectedResourceMetadata {
    resource: Option<String>,
    authorization_servers: Option<Vec<String>>,
    scopes_supported: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Default)]
struct AuthServerMetadata {
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    registration_endpoint: Option<String>,
    #[allow(dead_code)]
    scopes_supported: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct ClientRegistrationResponse {
    client_id: String,
    client_secret: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenEndpointResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    error: Option<String>,
    error_description: Option<String>,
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
    let www_authenticate = resp.header("www-authenticate").map(str::to_string);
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
        www_authenticate,
        messages,
    })
}

// ============================================================================
// OAuth 2.1 + PKCE + Dynamic Client Registration + Browser Redirect Otomatis
// ============================================================================

/// Buka URL di browser default sistem secara aman tanpa merusak karakter `&` di query string.
pub fn open_browser_url(raw_url: &str) -> Result<(), String> {
    let parsed = Url::parse(raw_url.trim()).map_err(|e| format!("URL login tidak valid: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => return Err(format!("Skema URL tidak diizinkan: {other}")),
    }
    let clean = parsed.as_str();

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let launched = Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", clean])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
        if launched.is_ok() {
            return Ok(());
        }
        let escaped = clean.replace('\'', "''");
        Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &format!("Start-Process '{escaped}'"),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Gagal membuka browser untuk login: {e}"))?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(clean)
            .spawn()
            .map_err(|e| format!("Gagal membuka browser untuk login: {e}"))?;
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(clean)
            .spawn()
            .or_else(|_| std::process::Command::new("brave-browser").arg(clean).spawn())
            .or_else(|_| std::process::Command::new("sensible-browser").arg(clean).spawn())
            .map_err(|e| format!("Gagal membuka browser untuk login: {e}"))?;
        Ok(())
    }
}

/// Ekstrak parameter dari header `WWW-Authenticate` (mis. `resource_metadata="..."` atau `scope="..."`).
pub fn parse_www_authenticate_param(header: &str, param_name: &str) -> Option<String> {
    let lower = header.to_ascii_lowercase();
    let needle = format!("{}=", param_name.to_ascii_lowercase());
    let mut search_from = 0;
    while let Some(rel_idx) = lower[search_from..].find(&needle) {
        let idx = search_from + rel_idx;
        let valid_boundary = idx == 0
            || matches!(
                header.as_bytes()[idx - 1],
                b' ' | b'\t' | b',' | b';'
            );
        let val_start = idx + needle.len();
        if !valid_boundary {
            search_from = val_start;
            continue;
        }
        let rest = header[val_start..].trim_start();
        if let Some(quoted) = rest.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = quoted.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(next_c) = chars.next() {
                        out.push(next_c);
                    }
                } else if c == '"' {
                    return Some(out);
                } else {
                    out.push(c);
                }
            }
            return Some(out);
        } else {
            let end = rest
                .find(|c: char| c == ',' || c == ';' || c.is_whitespace())
                .unwrap_or(rest.len());
            return Some(rest[..end].to_string());
        }
    }
    None
}

fn origin_and_path(u: &Url) -> Result<(String, String), String> {
    let host = u
        .host_str()
        .ok_or_else(|| "URL tidak memiliki host".to_string())?;
    let origin = match u.port() {
        Some(port) => format!("{}://{host}:{port}", u.scheme()),
        None => format!("{}://{host}", u.scheme()),
    };
    let path = u.path().trim_end_matches('/').to_string();
    Ok((origin, path))
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

fn fetch_json<T: for<'de> Deserialize<'de>>(agent: &ureq::Agent, url: &str) -> Option<T> {
    let resp = agent
        .get(url)
        .set("Accept", "application/json")
        .set("User-Agent", "Kotaromiyabi/1.0 (MCP OAuth)")
        .call()
        .ok()?;
    if resp.status() != 200 {
        return None;
    }
    let mut text = String::new();
    resp.into_reader()
        .take(512 * 1024)
        .read_to_string(&mut text)
        .ok()?;
    serde_json::from_str::<T>(&text).ok()
}

fn pkce_challenge_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn generate_pkce_and_state() -> Result<(String, String, String), String> {
    let mut verifier_bytes = [0u8; 32];
    getrandom::getrandom(&mut verifier_bytes)
        .map_err(|e| format!("Gagal membuat kode acak PKCE: {e}"))?;
    let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let challenge = pkce_challenge_s256(&verifier);

    let mut state_bytes = [0u8; 16];
    getrandom::getrandom(&mut state_bytes)
        .map_err(|e| format!("Gagal membuat state OAuth: {e}"))?;
    let mut state = String::with_capacity(32);
    for b in state_bytes {
        state.push_str(&format!("{b:02x}"));
    }
    Ok((verifier, challenge, state))
}

fn bind_callback_listener() -> Result<(TcpListener, u16), String> {
    for port in [19876u16, 19877, 19878, 0] {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            if let Ok(addr) = listener.local_addr() {
                return Ok((listener, addr.port()));
            }
        }
    }
    Err("Gagal membuka port callback lokal untuk login OAuth".to_string())
}

fn try_dynamic_client_registration(
    agent: &ureq::Agent,
    registration_endpoint: &str,
    redirect_uri: &str,
) -> Option<ClientRegistrationResponse> {
    let payload = serde_json::json!({
        "client_name": "Kotaromiyabi AI Desktop",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none"
    });
    let resp = agent
        .post(registration_endpoint)
        .set("Content-Type", "application/json")
        .set("Accept", "application/json")
        .set("User-Agent", "Kotaromiyabi/1.0 (MCP OAuth)")
        .send_string(&payload.to_string())
        .ok()?;
    if resp.status() != 200 && resp.status() != 201 {
        return None;
    }
    let mut text = String::new();
    resp.into_reader()
        .take(256 * 1024)
        .read_to_string(&mut text)
        .ok()?;
    serde_json::from_str::<ClientRegistrationResponse>(&text).ok()
}

enum CallbackOutcome {
    AuthCode(String),
    DirectToken(String),
}

fn send_callback_html(stream: &mut TcpStream, ok: bool, title: &str, subtitle: &str) {
    let accent = if ok { "#34d399" } else { "#fb7185" };
    let icon = if ok { "✅" } else { "⚠️" };
    let auto_close = if ok {
        "setTimeout(() => { try { window.close(); } catch (e) {} }, 1800);"
    } else {
        ""
    };
    let html = format!(
        "<!DOCTYPE html><html lang=\"id\"><head><meta charset=\"utf-8\">\
         <title>{title}</title>\
         <style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;\
         background:#020617;color:#f1f5f9;font-family:system-ui,-apple-system,sans-serif;}}\
         .card{{max-width:420px;padding:28px 32px;border-radius:20px;background:#0f172a;\
         border:1px solid rgba(56,189,248,.3);box-shadow:0 20px 50px rgba(0,0,0,.6);text-align:center;}}\
         h1{{font-size:18px;margin:12px 0 8px;color:{accent};}}\
         p{{font-size:13px;line-height:1.6;color:#94a3b8;margin:0;}}</style></head>\
         <body><div class=\"card\"><div style=\"font-size:36px\">{icon}</div>\
         <h1>{title}</h1><p>{subtitle}</p></div><script>{auto_close}</script></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn wait_for_oauth_callback(
    listener: TcpListener,
    expected_state: &str,
    timeout: Duration,
) -> Result<CallbackOutcome, String> {
    let _ = listener.set_nonblocking(true);
    let deadline = Instant::now() + timeout;

    while Instant::now() < deadline {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

                let mut first_line = String::new();
                {
                    let mut reader = BufReader::new(&stream);
                    let _ = reader.read_line(&mut first_line);
                }
                let target = first_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");

                if target.starts_with("/favicon.ico") {
                    let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
                    continue;
                }

                let parsed = match Url::parse(&format!("http://localhost{target}")) {
                    Ok(u) => u,
                    Err(_) => continue,
                };

                let mut code = None;
                let mut state = None;
                let mut direct_token = None;
                let mut err = None;
                let mut err_desc = None;

                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "code" => code = Some(v.into_owned()),
                        "state" => state = Some(v.into_owned()),
                        "access_token" | "token" => direct_token = Some(v.into_owned()),
                        "error" => err = Some(v.into_owned()),
                        "error_description" => err_desc = Some(v.into_owned()),
                        _ => {}
                    }
                }

                if let Some(e) = err {
                    let detail = err_desc.unwrap_or_else(|| e.clone());
                    send_callback_html(
                        &mut stream,
                        false,
                        "Login MCP Ditolak",
                        &format!("Server mengembalikan error: {detail}"),
                    );
                    return Err(format!("Login MCP ditolak oleh server: {detail}"));
                }

                if let Some(tok) = direct_token.filter(|s| !s.is_empty()) {
                    send_callback_html(
                        &mut stream,
                        true,
                        "Login MCP Berhasil!",
                        "Akun Kakak Pembina sudah terhubung ke Kotaromiyabi. Tab ini bisa ditutup.",
                    );
                    return Ok(CallbackOutcome::DirectToken(tok));
                }

                if let Some(c) = code.filter(|s| !s.is_empty()) {
                    if let Some(st) = state {
                        if st != expected_state {
                            send_callback_html(
                                &mut stream,
                                false,
                                "State OAuth Tidak Cocok",
                                "Demi keamanan, sesi login ini dibatalkan. Silakan coba lagi dari Kotaromiyabi.",
                            );
                            return Err("Validasi state OAuth gagal (state tidak cocok).".to_string());
                        }
                    }
                    send_callback_html(
                        &mut stream,
                        true,
                        "Login MCP Berhasil!",
                        "Akun Kakak Pembina sudah terhubung ke Kotaromiyabi. Tab ini bisa ditutup.",
                    );
                    return Ok(CallbackOutcome::AuthCode(c));
                }

                // Abaikan request lain yang belum membawa code/error
                let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                return Err(format!("Gagal menerima callback login: {e}"));
            }
        }
    }

    Err("Waktu tunggu login MCP habis (3 menit). Silakan klik Login / coba lagi setelah siap.".to_string())
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for &(k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

fn post_token_form(agent: &ureq::Agent, token_endpoint: &str, form_body: &str) -> Result<TokenEndpointResponse, String> {
    let resp = match agent
        .post(token_endpoint)
        .set("Content-Type", "application/x-www-form-urlencoded")
        .set("Accept", "application/json")
        .set("User-Agent", "Kotaromiyabi/1.0 (MCP OAuth)")
        .send_string(form_body)
    {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(ureq::Error::Transport(t)) => {
            return Err(format!("Gagal menghubungi endpoint token OAuth: {t}"));
        }
    };

    let status = resp.status();
    let mut text = String::new();
    resp.into_reader()
        .take(256 * 1024)
        .read_to_string(&mut text)
        .map_err(|e| format!("Gagal membaca respon token OAuth: {e}"))?;

    if let Ok(parsed) = serde_json::from_str::<TokenEndpointResponse>(&text) {
        if status >= 400 || parsed.access_token.is_none() {
            let reason = parsed
                .error_description
                .or(parsed.error)
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(format!("Penukaran token OAuth gagal: {reason}"));
        }
        return Ok(parsed);
    }

    // Fallback bila endpoint mengembalikan format query-string `access_token=...`
    let mut access_token = None;
    let mut refresh_token = None;
    let mut expires_in = None;
    for (k, v) in url::form_urlencoded::parse(text.as_bytes()) {
        match k.as_ref() {
            "access_token" => access_token = Some(v.into_owned()),
            "refresh_token" => refresh_token = Some(v.into_owned()),
            "expires_in" => expires_in = v.parse::<u64>().ok(),
            _ => {}
        }
    }
    if access_token.is_some() {
        return Ok(TokenEndpointResponse {
            access_token,
            refresh_token,
            expires_in,
            error: None,
            error_description: None,
        });
    }

    Err(format!(
        "Respon token OAuth tidak dikenali (HTTP {status}): {}",
        text.chars().take(160).collect::<String>()
    ))
}

/// Jalankan alur login MCP otomatis:
/// 1. Discover RFC 9728 (`.well-known/oauth-protected-resource`) & RFC 8414 (`.well-known/oauth-authorization-server`).
/// 2. Bila tersedia, jalankan Dynamic Client Registration + PKCE S256 + callback lokal `127.0.0.1`,
///    buka browser otomatis untuk login, lalu kembalikan `access_token`.
/// 3. Bila server tidak memakai OAuth standar, tetap buka URL login (dari pesan error/`_meta` atau origin server)
///    di browser secara otomatis (`mode = "browser_only"`).
pub fn oauth_login(
    mcp_url: &str,
    www_authenticate: Option<&str>,
    hint_auth_url: Option<&str>,
    saved_client_id: Option<&str>,
) -> Result<McpOAuthResult, String> {
    let parsed_mcp = Url::parse(mcp_url.trim())
        .map_err(|e| format!("Alamat MCP tidak valid: {e}"))?;
    let (mcp_origin, mcp_path) = origin_and_path(&parsed_mcp)?;

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .build();

    let www_prm_url = www_authenticate
        .and_then(|h| parse_www_authenticate_param(h, "resource_metadata"));
    let www_scope = www_authenticate
        .and_then(|h| parse_www_authenticate_param(h, "scope"));

    // 1. Protected Resource Metadata (RFC 9728)
    let mut prm_candidates = Vec::new();
    if let Some(u) = www_prm_url.filter(|s| s.starts_with("http://") || s.starts_with("https://")) {
        push_unique(&mut prm_candidates, u);
    }
    if !mcp_path.is_empty() {
        push_unique(
            &mut prm_candidates,
            format!("{mcp_origin}/.well-known/oauth-protected-resource{mcp_path}"),
        );
    }
    push_unique(
        &mut prm_candidates,
        format!("{mcp_origin}/.well-known/oauth-protected-resource"),
    );

    let mut prm: Option<ProtectedResourceMetadata> = None;
    for candidate in &prm_candidates {
        if let Some(found) = fetch_json::<ProtectedResourceMetadata>(&agent, candidate) {
            prm = Some(found);
            break;
        }
    }

    // 2. Authorization Server Metadata (RFC 8414 / OIDC Discovery)
    let issuer_raw = prm
        .as_ref()
        .and_then(|p| p.authorization_servers.as_ref())
        .and_then(|list| list.first())
        .cloned()
        .unwrap_or_else(|| mcp_origin.clone());

    let parsed_issuer = Url::parse(issuer_raw.trim()).unwrap_or(parsed_mcp.clone());
    let (issuer_origin, issuer_path) = origin_and_path(&parsed_issuer)?;

    let mut as_candidates = Vec::new();
    if !issuer_path.is_empty() {
        push_unique(
            &mut as_candidates,
            format!("{issuer_origin}/.well-known/oauth-authorization-server{issuer_path}"),
        );
        push_unique(
            &mut as_candidates,
            format!("{issuer_origin}/.well-known/openid-configuration{issuer_path}"),
        );
        push_unique(
            &mut as_candidates,
            format!("{issuer_origin}{issuer_path}/.well-known/openid-configuration"),
        );
    }
    push_unique(
        &mut as_candidates,
        format!("{issuer_origin}/.well-known/oauth-authorization-server"),
    );
    push_unique(
        &mut as_candidates,
        format!("{issuer_origin}/.well-known/openid-configuration"),
    );

    let mut as_meta: Option<AuthServerMetadata> = None;
    for candidate in &as_candidates {
        if let Some(found) = fetch_json::<AuthServerMetadata>(&agent, candidate) {
            if found.authorization_endpoint.is_some() && found.token_endpoint.is_some() {
                as_meta = Some(found);
                break;
            }
        }
    }

    // Siapkan listener lokal lebih awal supaya port `redirect_uri` konsisten untuk DCR & authorize
    let (listener, port) = bind_callback_listener()?;
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    // Fallback MCP 2025-03-26 default endpoints bila PRM ada atau `/register` merespons
    let mut pre_registered: Option<ClientRegistrationResponse> = None;
    if as_meta.is_none() {
        let default_reg = format!("{issuer_origin}/register");
        if let Some(reg) = try_dynamic_client_registration(&agent, &default_reg, &redirect_uri) {
            pre_registered = Some(reg);
            as_meta = Some(AuthServerMetadata {
                authorization_endpoint: Some(format!("{issuer_origin}/authorize")),
                token_endpoint: Some(format!("{issuer_origin}/token")),
                registration_endpoint: Some(default_reg),
                scopes_supported: None,
            });
        } else if prm.as_ref().and_then(|p| p.authorization_servers.as_ref()).is_some() {
            as_meta = Some(AuthServerMetadata {
                authorization_endpoint: Some(format!("{issuer_origin}/authorize")),
                token_endpoint: Some(format!("{issuer_origin}/token")),
                registration_endpoint: None,
                scopes_supported: None,
            });
        }
    }

    // 3. Jika server tidak menyediakan endpoint OAuth 2.1, buka URL login web secara langsung
    let Some(meta) = as_meta else {
        drop(listener);
        let fallback_url = hint_auth_url
            .map(str::trim)
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            .map(str::to_string)
            .unwrap_or_else(|| mcp_origin.clone());
        open_browser_url(&fallback_url)?;
        return Ok(McpOAuthResult {
            mode: "browser_only".to_string(),
            access_token: None,
            refresh_token: None,
            expires_in: None,
            client_id: None,
            client_secret: None,
            token_endpoint: None,
            authorization_url: fallback_url,
        });
    };

    let authorization_endpoint = meta
        .authorization_endpoint
        .ok_or_else(|| "Metadata OAuth tidak memiliki authorization_endpoint".to_string())?;
    let token_endpoint = meta
        .token_endpoint
        .ok_or_else(|| "Metadata OAuth tidak memiliki token_endpoint".to_string())?;

    // 4. Dynamic Client Registration (RFC 7591) atau fallback client_id
    let registered = pre_registered.or_else(|| {
        meta.registration_endpoint
            .as_deref()
            .and_then(|ep| try_dynamic_client_registration(&agent, ep, &redirect_uri))
    });

    let (client_id, client_secret) = match registered {
        Some(r) => (r.client_id, r.client_secret),
        None => (
            saved_client_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("kotaromiyabi")
                .to_string(),
            None,
        ),
    };

    // 5. Bangun URL otorisasi + PKCE S256
    let (code_verifier, code_challenge, state) = generate_pkce_and_state()?;
    let scope = www_scope.or_else(|| {
        prm.as_ref()
            .and_then(|p| p.scopes_supported.as_ref())
            .filter(|s| !s.is_empty() && s.len() <= 12)
            .map(|s| s.join(" "))
    });
    let resource_param = prm.as_ref().and_then(|p| p.resource.clone());

    let mut auth_url = Url::parse(&authorization_endpoint)
        .map_err(|e| format!("URL otorisasi OAuth tidak valid: {e}"))?;
    {
        let mut qp = auth_url.query_pairs_mut();
        qp.append_pair("response_type", "code");
        qp.append_pair("client_id", &client_id);
        qp.append_pair("redirect_uri", &redirect_uri);
        qp.append_pair("code_challenge", &code_challenge);
        qp.append_pair("code_challenge_method", "S256");
        qp.append_pair("state", &state);
        if let Some(ref sc) = scope.as_deref().filter(|s| !s.trim().is_empty()) {
            qp.append_pair("scope", sc);
        }
        if let Some(ref res_uri) = resource_param.as_deref().filter(|s| !s.trim().is_empty()) {
            qp.append_pair("resource", res_uri);
        }
    }

    let auth_url_str = auth_url.to_string();
    open_browser_url(&auth_url_str)?;

    // 6. Tunggu browser kembali ke `http://127.0.0.1:<port>/callback`
    match wait_for_oauth_callback(listener, &state, Duration::from_secs(OAUTH_TIMEOUT_SECS))? {
        CallbackOutcome::DirectToken(tok) => Ok(McpOAuthResult {
            mode: "oauth".to_string(),
            access_token: Some(tok),
            refresh_token: None,
            expires_in: None,
            client_id: Some(client_id),
            client_secret,
            token_endpoint: Some(token_endpoint),
            authorization_url: auth_url_str,
        }),
        CallbackOutcome::AuthCode(code) => {
            let mut pairs: Vec<(&str, &str)> = vec![
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", &redirect_uri),
                ("client_id", &client_id),
                ("code_verifier", &code_verifier),
            ];
            if let Some(ref secret) = client_secret {
                pairs.push(("client_secret", secret));
            }
            if let Some(ref res_uri) = resource_param.as_deref().filter(|s| !s.trim().is_empty()) {
                pairs.push(("resource", res_uri));
            }
            let token_res = post_token_form(&agent, &token_endpoint, &form_encode(&pairs))?;
            Ok(McpOAuthResult {
                mode: "oauth".to_string(),
                access_token: token_res.access_token,
                refresh_token: token_res.refresh_token,
                expires_in: token_res.expires_in,
                client_id: Some(client_id),
                client_secret,
                token_endpoint: Some(token_endpoint),
                authorization_url: auth_url_str,
            })
        }
    }
}

/// Perbarui `access_token` secara diam-diam memakai `refresh_token` bila tersedia.
pub fn oauth_refresh(
    token_endpoint: &str,
    refresh_token: &str,
    client_id: &str,
    client_secret: Option<&str>,
) -> Result<McpTokenRefreshResult, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .build();
    let mut pairs: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token.trim()),
        ("client_id", client_id.trim()),
    ];
    if let Some(sec) = client_secret.map(str::trim).filter(|s| !s.is_empty()) {
        pairs.push(("client_secret", sec));
    }
    let res = post_token_form(&agent, token_endpoint.trim(), &form_encode(&pairs))?;
    let access_token = res
        .access_token
        .ok_or_else(|| "Refresh token tidak mengembalikan access_token".to_string())?;
    Ok(McpTokenRefreshResult {
        access_token,
        refresh_token: res.refresh_token,
        expires_in: res.expires_in,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        parse_sse, parse_www_authenticate_param, pkce_challenge_s256, read_sse_until_response,
    };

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

    #[test]
    fn www_authenticate_extracts_prm_and_scope() {
        let hdr = r#"Bearer realm="mcp", error="invalid_token", resource_metadata="https://cpa.example.com/.well-known/oauth-protected-resource", scope="cpa:read profile""#;
        assert_eq!(
            parse_www_authenticate_param(hdr, "resource_metadata").as_deref(),
            Some("https://cpa.example.com/.well-known/oauth-protected-resource")
        );
        assert_eq!(
            parse_www_authenticate_param(hdr, "scope").as_deref(),
            Some("cpa:read profile")
        );
    }

    #[test]
    fn pkce_rfc7636_test_vector() {
        // RFC 7636 Appendix B
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_challenge_s256(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
