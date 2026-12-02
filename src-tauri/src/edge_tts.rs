use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Once;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use tungstenite::{connect, Message};

const TRUSTED_CLIENT_TOKEN: &str = "6A5AA1D4EAFF4E9FB37E23D68491D6F4";
const CHROMIUM_FULL_VERSION: &str = "143.0.3650.75";
const CHROMIUM_MAJOR_VERSION: &str = "143";
const WIN_EPOCH_SECS: i64 = 11_644_473_600;

static INIT_TLS: Once = Once::new();
static REQ_COUNTER: AtomicU64 = AtomicU64::new(1);

fn ensure_rustls_provider() {
    INIT_TLS.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

// ============================================================================
// Sec-MS-GEC v2 Token Generator (CS64 + Modified SHA-256)
// ============================================================================

const SHA256_INITIAL: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const SHA256_STATE: [u32; 8] = [
    0xFD9FBEA2, 0x91243CE7, 0xBE499094, 0xCD2E1E0A,
    0x6C006F49, 0x04BD35AB, 0xFEB0A7E4, 0x03EFFBD2,
];

const SHA256_SCHEDULE: [u32; 14] = [
    0xEB24BF9E, 0x1558691F, 0xA0C09EE2, 0x0CFA32BA,
    0xA622EE8C, 0xD1DD9491, 0xC0DD25A0, 0xF9E70AB6,
    0xF0C31573, 0x7058CE4E, 0x7188E606, 0x00E5AB33,
    0xD258B060, 0x72766564,
];

const SHA256_K: [u32; 64] = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
];

const SHA256_ADJUSTMENT: u32 = 0xC9DC06A7;
const SHA256_SIGMA0_ADJ: u32 = 0x059C0B80;
const SHA256_SIGMA1_ADJ: u32 = 0x000B92C0;

const CS64_COEFFS: [(u32, u32); 14] = [
    (0xE82E91B1, 0xB32700D0),
    (0x44DE24C6, 0x88DFF51D),
    (0x3BEB65BC, 0x29514038),
    (0xC89C5933, 0xB328CBDF),
    (0x8D1EC211, 0xD405B4D5),
    (0x314EF5D5, 0x26E55F3C),
    (0xE92491B1, 0x607801C6),
    (0xF0A5B9D5, 0x82B2C1FB),
    (0x06064CF3, 0xFA51A3DA),
    (0xDA79FA60, 0x207CC464),
    (0xBED20560, 0x3C3C74F3),
    (0x89F9C9F8, 0xD2D14B61),
    (0x35FA38C6, 0xBB04A2C1),
    (0xCB49E3C6, 0xC5626167),
];
const CS64_FACTOR: u32 = 0x82893933;
const CS64_ADJ0: u32 = 0xF2F90B1A;
const CS64_ADJ1: u32 = 0x0B1A0000;

#[inline]
fn sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline]
fn sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

fn expand_schedule(w: &mut [u32; 64], start: usize) {
    for i in start..64 {
        w[i] = sigma1(w[i - 2])
            .wrapping_add(w[i - 7])
            .wrapping_add(sigma0(w[i - 15]))
            .wrapping_add(w[i - 16]);
    }
}

fn sha256_rounds(mut s: [u32; 8], w: &[u32; 64], first_round: usize) -> [u32; 8] {
    for i in first_round..64 {
        let k = if first_round == 14 && i == 14 {
            SHA256_ADJUSTMENT
        } else {
            SHA256_K[i]
        };
        let big_s1 = s[4].rotate_right(6) ^ s[4].rotate_right(11) ^ s[4].rotate_right(25);
        let ch = s[6] ^ (s[4] & (s[5] ^ s[6]));
        let t1 = s[7]
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(k)
            .wrapping_add(w[i]);
        let big_s0 = s[0].rotate_right(2) ^ s[0].rotate_right(13) ^ s[0].rotate_right(22);
        let maj = (s[0] & s[1]) | (s[2] & (s[0] | s[1]));
        let t2 = big_s0.wrapping_add(maj);

        s = [
            t1.wrapping_add(t2),
            s[0],
            s[1],
            s[2],
            s[3].wrapping_add(t1),
            s[4],
            s[5],
            s[6],
        ];
    }
    s
}

fn token_sha256_init(prefix7: &[u8]) -> [u32; 8] {
    let mut w = [0u32; 64];
    w[14] = ((prefix7[0] as u32) << 16) | ((prefix7[1] as u32) << 8) | (prefix7[2] as u32);
    w[15] = u32::from_be_bytes([prefix7[3], prefix7[4], prefix7[5], prefix7[6]]);

    for i in 16..30 {
        let mut val = SHA256_SCHEDULE[i - 16];
        if i - 2 >= 14 {
            let s1 = if i == 16 {
                sigma1(w[i - 2]) ^ SHA256_SIGMA1_ADJ
            } else {
                sigma1(w[i - 2])
            };
            val = val.wrapping_add(s1);
        }
        if i - 7 >= 14 {
            val = val.wrapping_add(w[i - 7]);
        }
        if i - 15 >= 14 {
            let s0 = if i == 29 {
                sigma0(w[i - 15]) ^ SHA256_SIGMA0_ADJ
            } else {
                sigma0(w[i - 15])
            };
            val = val.wrapping_add(s0);
        }
        w[i] = val;
    }

    w[30] = sigma1(w[28])
        .wrapping_add(w[23])
        .wrapping_add(sigma0(w[15]))
        .wrapping_add(w[14])
        .wrapping_add(SHA256_ADJUSTMENT)
        .wrapping_sub(SHA256_K[14]);

    expand_schedule(&mut w, 31);
    let working = sha256_rounds(SHA256_STATE, &w, 14);
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = SHA256_INITIAL[i].wrapping_add(working[i]);
    }
    out
}

fn token_sha256_digest(data: &[u8]) -> [u8; 32] {
    let length = 57 + data.len();
    let pad_zeros = (55usize.wrapping_sub(length)) % 64;
    let mut padded = Vec::with_capacity(data.len() + 1 + pad_zeros + 8);
    padded.extend_from_slice(&data[7..]);
    padded.push(0x80);
    padded.resize(padded.len() + pad_zeros, 0);
    padded.extend_from_slice(&((length as u64) * 8).to_be_bytes());

    let mut state = token_sha256_init(&data[..7]);
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        expand_schedule(&mut w, 16);
        let working = sha256_rounds(state, &w, 0);
        for i in 0..8 {
            state[i] = state[i].wrapping_add(working[i]);
        }
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_be_bytes());
    }
    out
}

fn cs64_digest(data: &[u8], digest: &[u8; 32]) -> (u32, u32) {
    let key_a = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) | 1;
    let key_b = u32::from_le_bytes([digest[4], digest[5], digest[6], digest[7]]) | 1;
    let factors = [
        key_a.wrapping_mul(CS64_FACTOR),
        key_b.wrapping_mul(CS64_FACTOR),
    ];

    let mut terms: Vec<u32> = Vec::with_capacity(32);
    let mut offsets: Vec<u32> = Vec::with_capacity(32);
    for (idx, &(coeff, off)) in CS64_COEFFS.iter().enumerate() {
        terms.push(coeff.wrapping_mul(factors[idx % 2]));
        offsets.push(off);
    }

    let mut prefixed = Vec::with_capacity(data.len() + 8);
    prefixed.push(0u8);
    prefixed.extend_from_slice(data);
    while prefixed.len() % 4 != 0 {
        prefixed.push(0);
    }
    let mut words: Vec<u32> = prefixed
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    if words.len() % 2 != 0 {
        words.push(0);
    }

    for (idx, &word) in words.iter().enumerate() {
        let mut term = word.wrapping_mul(if idx % 2 == 0 { key_a } else { key_b });
        let mut offset = word
            .rotate_left(16)
            .wrapping_mul(if idx % 2 == 0 { 0xEF0569FB } else { 0xC31713DB });
        if idx == 0 {
            term = term.wrapping_add(CS64_ADJ0.wrapping_mul(factors[0]));
            offset = offset.wrapping_add(CS64_ADJ1);
        }
        terms.push(term);
        offsets.push(offset);
    }

    let mut swap_acc: u32 = 0;
    let mut swap_last: u32 = 0;
    let mut st: u32 = 0;
    let mut acc: u32 = 0;

    for i in (0..terms.len()).step_by(2) {
        let x = terms[i];
        let y = terms[i + 1];

        let t = offsets[i].wrapping_add(x).rotate_left(16);
        let q = t.wrapping_mul(0x76F50F34);
        swap_acc = swap_acc.wrapping_add(q.rotate_left(16).wrapping_mul(0xC3EFEA97).wrapping_add(q));

        let t = offsets[i + 1].wrapping_add(y).rotate_left(16);
        let q = t.wrapping_mul(0x1881CE3C);
        swap_last = q.rotate_left(16).wrapping_mul(0x35BD1EC9).wrapping_add(q);
        swap_acc = swap_acc.wrapping_add(swap_last);

        st = st.wrapping_mul(key_a).wrapping_add(x);
        st = st.rotate_left(16).wrapping_mul(0xCF98B111);
        st = st.rotate_left(16).wrapping_mul(0x87085B9F);
        st = st.rotate_left(16).wrapping_mul(0x12CEB96D);
        st = st.rotate_left(16).wrapping_mul(0x257E1D83);
        acc = acc.wrapping_add(st);

        let mut t2 = st.wrapping_mul(key_b).wrapping_add(y);
        t2 = t2.rotate_left(16).wrapping_mul(0xA27416F5);
        t2 = t2.rotate_left(16).wrapping_mul(0xD38396FF);
        st = t2
            .rotate_left(16)
            .wrapping_mul(0x7C932B89)
            .rotate_left(16)
            .wrapping_mul(0xBFA49F69);
        acc = acc.wrapping_add(st);
    }

    (swap_last ^ st, swap_acc ^ acc)
}

fn bytes_to_upper_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02X}"));
    }
    out
}

fn generate_sec_ms_gec_v2(clock_skew_secs: i64) -> String {
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
        + clock_skew_secs;
    let win_secs = unix_secs + WIN_EPOCH_SECS;
    let floored = win_secs - win_secs.rem_euclid(300);
    let ticks = (floored as i128) * 10_000_000;
    let raw = format!("{ticks}{TRUSTED_CLIENT_TOKEN}");

    let digest = token_sha256_digest(raw.as_bytes());
    let (c0, c1) = cs64_digest(raw.as_bytes(), &digest);
    let mut cs64_bytes = [0u8; 8];
    cs64_bytes[..4].copy_from_slice(&c0.to_le_bytes());
    cs64_bytes[4..].copy_from_slice(&c1.to_le_bytes());

    format!(
        "{}-{}",
        bytes_to_upper_hex(&cs64_bytes),
        bytes_to_upper_hex(&digest)
    )
}

// ============================================================================
// WebSocket Client & SSML Synthesis
// ============================================================================

fn generate_hex_id(salt: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = REQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    let digest = Sha256::digest(format!("{nanos}:{seq}:{salt}").as_bytes());
    bytes_to_upper_hex(&digest[..16])
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\n' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

fn voice_lang(voice: &str) -> String {
    let parts: Vec<&str> = voice.split('-').collect();
    if parts.len() >= 2 {
        format!("{}-{}", parts[0], parts[1])
    } else {
        "id-ID".to_string()
    }
}

fn format_rate(rate: f32) -> String {
    let pct = ((rate.clamp(0.5, 2.0) - 1.0) * 100.0).round() as i32;
    if pct >= 0 {
        format!("+{pct}%")
    } else {
        format!("{pct}%")
    }
}

fn format_pitch(pitch: f32) -> String {
    let hz = ((pitch.clamp(0.5, 1.8) - 1.0) * 50.0).round() as i32;
    if hz >= 0 {
        format!("+{hz}Hz")
    } else {
        format!("{hz}Hz")
    }
}

fn parse_http_date_unix(date_str: &str) -> Option<i64> {
    let parts: Vec<&str> = date_str.split_whitespace().collect();
    if parts.len() < 5 {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let month: i64 = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let hms: Vec<&str> = parts[4].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour: i64 = hms[0].parse().ok()?;
    let min: i64 = hms[1].parse().ok()?;
    let sec: i64 = hms[2].parse().ok()?;

    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

fn try_synthesize_once(
    text: &str,
    voice: &str,
    rate: f32,
    pitch: f32,
    clock_skew_secs: i64,
) -> Result<Vec<u8>, (String, Option<i64>)> {
    let conn_id = generate_hex_id("conn").to_lowercase();
    let req_id = generate_hex_id("req").to_lowercase();
    let muid = generate_hex_id("muid");
    let sec_ms_gec = generate_sec_ms_gec_v2(clock_skew_secs);

    let url = format!(
        "wss://speech.platform.bing.com/consumer/speech/synthesize/readaloud/edge/v1\
         ?TrustedClientToken={TRUSTED_CLIENT_TOKEN}\
         &ConnectionId={conn_id}\
         &Sec-MS-GEC={sec_ms_gec}\
         &Sec-MS-GEC-Version=2-{CHROMIUM_FULL_VERSION}"
    );

    let mut request = url
        .into_client_request()
        .map_err(|e| (format!("URL request gagal: {e}"), None))?;

    let headers = request.headers_mut();
    let ua = format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
         Chrome/{CHROMIUM_MAJOR_VERSION}.0.0.0 Safari/537.36 Edg/{CHROMIUM_MAJOR_VERSION}.0.0.0"
    );
    headers.insert("Pragma", HeaderValue::from_static("no-cache"));
    headers.insert("Cache-Control", HeaderValue::from_static("no-cache"));
    headers.insert(
        "Origin",
        HeaderValue::from_static("chrome-extension://jdiccldimpdaibmpdkjnbmckianbfold"),
    );
    headers.insert("Accept-Language", HeaderValue::from_static("en-US,en;q=0.9"));
    if let Ok(v) = HeaderValue::from_str(&ua) {
        headers.insert("User-Agent", v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("muid={muid};")) {
        headers.insert("Cookie", v);
    }

    let (mut socket, _resp) = connect(request).map_err(|err| {
        let skew_hint = match &err {
            tungstenite::Error::Http(resp) => resp
                .headers()
                .get("date")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_http_date_unix)
                .map(|server_unix| {
                    let local_unix = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    server_unix - local_unix
                }),
            _ => None,
        };
        (format!("Koneksi Edge Neural TTS gagal: {err}"), skew_hint)
    })?;

    // 1. Kirim speech.config (MP3 24kHz 48kbps mono)
    let config_msg = concat!(
        "Content-Type:application/json; charset=utf-8\r\n",
        "Path:speech.config\r\n\r\n",
        "{\"context\":{\"synthesis\":{\"audio\":{\"metadataoptions\":",
        "{\"sentenceBoundaryEnabled\":\"false\",\"wordBoundaryEnabled\":\"false\"},",
        "\"outputFormat\":\"audio-24khz-48kbitrate-mono-mp3\"}}}}"
    );
    socket
        .send(Message::Text(config_msg.into()))
        .map_err(|e| (format!("Gagal mengirim speech.config: {e}"), None))?;

    // 2. Kirim SSML
    let lang = voice_lang(voice);
    let rate_str = format_rate(rate);
    let pitch_str = format_pitch(pitch);
    let escaped = escape_xml(text);
    let ssml_msg = format!(
        "X-RequestId:{req_id}\r\n\
         Content-Type:application/ssml+xml\r\n\
         Path:ssml\r\n\r\n\
         <speak version='1.0' xmlns='http://www.w3.org/2001/10/synthesis' xml:lang='{lang}'>\
         <voice name='{voice}'>\
         <prosody pitch='{pitch_str}' rate='{rate_str}' volume='+0%'>{escaped}</prosody>\
         </voice></speak>"
    );
    socket
        .send(Message::Text(ssml_msg.into()))
        .map_err(|e| (format!("Gagal mengirim SSML: {e}"), None))?;

    // 3. Kumpulkan chunk audio MP3 hingga menerima Path:turn.end
    let mut audio_bytes: Vec<u8> = Vec::with_capacity(32 * 1024);
    loop {
        match socket.read() {
            Ok(Message::Binary(bin)) => {
                if bin.len() < 2 {
                    continue;
                }
                let header_len = u16::from_be_bytes([bin[0], bin[1]]) as usize;
                let data_start = 2 + header_len;
                if data_start < bin.len() {
                    let header_str = String::from_utf8_lossy(&bin[2..data_start]);
                    if header_str.contains("Path:audio") {
                        audio_bytes.extend_from_slice(&bin[data_start..]);
                    }
                }
            }
            Ok(Message::Text(txt)) => {
                if txt.contains("Path:turn.end") {
                    break;
                }
            }
            Ok(Message::Close(_)) => break,
            Ok(_) => {}
            Err(e) => {
                if !audio_bytes.is_empty() {
                    break;
                }
                return Err((format!("Gagal membaca stream Edge TTS: {e}"), None));
            }
        }
    }

    let _ = socket.close(None);
    if audio_bytes.is_empty() {
        return Err(("Edge Neural TTS tidak mengembalikan audio.".to_string(), None));
    }
    Ok(audio_bytes)
}

/// Sintesis teks menjadi MP3 lewat Microsoft Edge Neural TTS (Sec-MS-GEC v2, gratis, auto clock-skew)
pub fn synthesize_mp3(text: &str, voice: &str, rate: f32, pitch: f32) -> Result<Vec<u8>, String> {
    ensure_rustls_provider();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("Teks kosong.".to_string());
    }
    let voice_name = if voice.trim().is_empty() {
        "id-ID-GadisNeural"
    } else {
        voice.trim()
    };

    match try_synthesize_once(trimmed, voice_name, rate, pitch, 0) {
        Ok(bytes) => Ok(bytes),
        Err((_err, Some(skew))) if skew.abs() >= 60 => {
            try_synthesize_once(trimmed, voice_name, rate, pitch, skew).map_err(|(e, _)| e)
        }
        Err((err, _)) => Err(err),
    }
}
