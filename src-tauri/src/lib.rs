mod edge_tts;
mod mcp;

use serde::Serialize;

#[derive(Debug, Clone, Serialize, Default)]
pub struct MediaInfo {
    pub active: bool,
    pub title: String,
    pub artist: String,
    pub album: String,
    pub source: String,
    pub status: String, // "playing" | "paused" | "stopped"
}

fn encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push_str("%20"),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn friendly_source_name(raw_id: &str) -> String {
    let low = raw_id.to_lowercase();
    if low.contains("brave") {
        "Brave".to_string()
    } else if low.contains("spotify") {
        "Spotify".to_string()
    } else if low.contains("opentubex") {
        "OpenTubeX".to_string()
    } else if low.contains("chrome") {
        "Chrome".to_string()
    } else if low.contains("msedge") || low.contains("edge") {
        "Edge".to_string()
    } else if low.contains("firefox") {
        "Firefox".to_string()
    } else {
        raw_id
            .rsplit(['\\', '/', '!'])
            .next()
            .unwrap_or("Media")
            .trim_end_matches(".exe")
            .to_string()
    }
}

#[cfg(target_os = "windows")]
fn read_windows_media_info() -> MediaInfo {
    use windows::Media::Control::{
        GlobalSystemMediaTransportControlsSessionManager as SessionManager,
        GlobalSystemMediaTransportControlsSessionPlaybackStatus as PlaybackStatus,
    };

    let Ok(op) = SessionManager::RequestAsync() else {
        return MediaInfo::default();
    };
    let Ok(manager) = op.get() else {
        return MediaInfo::default();
    };
    let Ok(session) = manager.GetCurrentSession() else {
        return MediaInfo::default();
    };

    let source_raw = session
        .SourceAppUserModelId()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();

    let status = session
        .GetPlaybackInfo()
        .and_then(|info| info.PlaybackStatus())
        .map(|st| match st {
            PlaybackStatus::Playing => "playing",
            PlaybackStatus::Paused => "paused",
            _ => "stopped",
        })
        .unwrap_or("stopped")
        .to_string();

    let (title, artist, album) = session
        .TryGetMediaPropertiesAsync()
        .ok()
        .and_then(|op| op.get().ok())
        .map(|props| {
            let t = props.Title().map(|s| s.to_string_lossy()).unwrap_or_default();
            let a = props.Artist().map(|s| s.to_string_lossy()).unwrap_or_default();
            let al = props.AlbumTitle().map(|s| s.to_string_lossy()).unwrap_or_default();
            (t, a, al)
        })
        .unwrap_or_default();

    let active = !title.trim().is_empty() || status == "playing" || status == "paused";
    MediaInfo {
        active,
        title,
        artist,
        album,
        source: friendly_source_name(&source_raw),
        status,
    }
}

#[cfg(not(target_os = "windows"))]
fn read_windows_media_info() -> MediaInfo {
    MediaInfo::default()
}

#[cfg(target_os = "windows")]
fn run_windows_media_control(action: &str) -> Result<bool, String> {
    use windows::Media::Control::GlobalSystemMediaTransportControlsSessionManager as SessionManager;

    let manager = SessionManager::RequestAsync()
        .map_err(|e| e.to_string())?
        .get()
        .map_err(|e| e.to_string())?;

    let session = manager
        .GetCurrentSession()
        .map_err(|_| "Tidak ada media aktif yang terdeteksi.".to_string())?;

    let ok = match action {
        "play" => session.TryPlayAsync().map_err(|e| e.to_string())?.get(),
        "pause" => session.TryPauseAsync().map_err(|e| e.to_string())?.get(),
        "toggle" => session.TryTogglePlayPauseAsync().map_err(|e| e.to_string())?.get(),
        "next" => session.TrySkipNextAsync().map_err(|e| e.to_string())?.get(),
        "prev" => session.TrySkipPreviousAsync().map_err(|e| e.to_string())?.get(),
        _ => return Err(format!("Perintah media tidak dikenal: {action}")),
    }
    .map_err(|e| e.to_string())?;

    Ok(ok)
}

#[cfg(not(target_os = "windows"))]
fn run_windows_media_control(_action: &str) -> Result<bool, String> {
    Err("Kontrol media SMTC tersedia di Windows.".to_string())
}

/// Membaca informasi media/lagu yang sedang diputar di Windows (Brave/Spotify, OpenTubeX, dll.)
#[tauri::command]
async fn get_media_info() -> MediaInfo {
    tauri::async_runtime::spawn_blocking(read_windows_media_info)
        .await
        .unwrap_or_default()
}

/// Mengirim perintah kontrol media universal Windows (play, pause, toggle, next, prev)
#[tauri::command]
async fn media_control(action: String) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || run_windows_media_control(&action))
        .await
        .map_err(|e| e.to_string())?
}

/// Membuka Spotify Web (atau halaman pencarian lagu) langsung di Brave Browser
#[tauri::command]
fn open_spotify_brave(query: String) -> Result<String, String> {
    let trimmed = query.trim();
    let url = if trimmed.is_empty() {
        "https://open.spotify.com/".to_string()
    } else {
        format!(
            "https://open.spotify.com/search/{}",
            encode_uri_component(trimmed)
        )
    };

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::path::PathBuf;
        use std::process::Command;

        let mut candidates = vec![
            PathBuf::from(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
            PathBuf::from(r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe"),
        ];
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            candidates.push(
                PathBuf::from(local_app)
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("Application")
                    .join("brave.exe"),
            );
        }

        if let Some(brave_path) = candidates.into_iter().find(|p| p.exists()) {
            Command::new(brave_path)
                .arg(&url)
                .spawn()
                .map_err(|e| format!("Gagal membuka Brave: {e}"))?;
            return Ok(format!("Brave: {url}"));
        }

        // Fallback ke browser default jika lokasi Brave tidak standar
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        Command::new("cmd")
            .args(["/C", "start", "", &url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Gagal membuka browser: {e}"))?;
        Ok(format!("Browser default: {url}"))
    }

    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .args(["-a", "Brave Browser", &url])
            .spawn()
            .or_else(|_| std::process::Command::new("open").arg(&url).spawn())
            .map_err(|e| e.to_string())?;
        Ok(url)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("brave-browser")
            .arg(&url)
            .spawn()
            .or_else(|_| std::process::Command::new("xdg-open").arg(&url).spawn())
            .map_err(|e| e.to_string())?;
        Ok(url)
    }
}

/// Sintesis teks ke audio MP3 menggunakan Microsoft Edge Neural TTS langsung dari backend Rust
#[tauri::command]
async fn edge_tts_speak(
    text: String,
    voice: String,
    rate: Option<f32>,
    pitch: Option<f32>,
) -> Result<tauri::ipc::Response, String> {
    let r = rate.unwrap_or(1.05);
    let p = pitch.unwrap_or(1.05);
    let mp3 = tauri::async_runtime::spawn_blocking(move || {
        edge_tts::synthesize_mp3(&text, &voice, r, p)
    })
    .await
    .map_err(|e| e.to_string())??;
    Ok(tauri::ipc::Response::new(mp3))
}

/// Kirim satu pesan JSON-RPC ke MCP server (Streamable HTTP) dari backend agar bebas CORS
#[tauri::command]
async fn mcp_post(
    url: String,
    body: String,
    session_id: Option<String>,
    auth_token: Option<String>,
    protocol_version: Option<String>,
) -> Result<mcp::McpHttpResponse, String> {
    tauri::async_runtime::spawn_blocking(move || {
        mcp::post(
            &url,
            &body,
            session_id.as_deref(),
            auth_token.as_deref(),
            protocol_version.as_deref(),
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Buka login OAuth 2.1 + PKCE otomatis di browser untuk MCP server & tangkap callback token lokal
#[tauri::command]
async fn mcp_oauth_login(
    mcp_url: String,
    www_authenticate: Option<String>,
    hint_auth_url: Option<String>,
    saved_client_id: Option<String>,
) -> Result<mcp::McpOAuthResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        mcp::oauth_login(
            &mcp_url,
            www_authenticate.as_deref(),
            hint_auth_url.as_deref(),
            saved_client_id.as_deref(),
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Perbarui access_token MCP secara diam-diam memakai refresh_token
#[tauri::command]
async fn mcp_oauth_refresh(
    token_endpoint: String,
    refresh_token: String,
    client_id: String,
    client_secret: Option<String>,
) -> Result<mcp::McpTokenRefreshResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        mcp::oauth_refresh(
            &token_endpoint,
            &refresh_token,
            &client_id,
            client_secret.as_deref(),
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Buka URL eksternal di browser default sistem secara aman
#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    mcp::open_browser_url(&url)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_media_info,
            media_control,
            open_spotify_brave,
            edge_tts_speak,
            mcp_post,
            mcp_oauth_login,
            mcp_oauth_refresh,
            open_external_url
        ])
        .run(tauri::generate_context!())
        .expect("gagal menjalankan aplikasi Kotaromiyabi");
}
