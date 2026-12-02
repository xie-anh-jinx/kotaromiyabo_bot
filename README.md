# Kotaromiyabi

Aplikasi asisten AI desktop Kotaromiyabi

## Download `.exe` (Windows)

Build otomatis berjalan lewat GitHub Actions (`.github/workflows/release-windows.yml`). Unduh file siap pakai di halaman **Releases**:

👉 **https://github.com/xie-anh-jinx/kotaromiyabo_bot/releases**

File yang tersedia:
- `Kotaromiyabi_1.0.0_x64-setup.exe` — Installer Windows
- `Kotaromiyabi-portable.exe` — Langsung jalankan tanpa install
- `Kotaromiyabi_1.0.0_x64_en-US.msi` — Installer MSI

## Struktur Proyek

```
kotaromiyabi/
├── src/
│   └── index.html              # Asisten 2D Lite Kotaromiyabi (SVG, Chat Accordion, Pomodoro, Catatan, Tauri v2)
├── src-tauri/
│   ├── tauri.conf.json         # Konfigurasi jendela frameless, transparent, alwaysOnTop, withGlobalTauri
│   ├── capabilities/default.json
│   ├── Cargo.toml
│   ├── icons/                  # Ikon desktop siap pakai
│   └── src/{main.rs, lib.rs}
└── package.json
```

## 1. Prasyarat

1. **Node.js (LTS)** & **Rust / Cargo** (`rustup update stable`)
2. **Dependensi Sistem:**
   - **Linux (Ubuntu/Debian):**
     ```bash
     sudo apt install libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev
     ```
   - **Windows:** Visual Studio C++ Build Tools (WebView2 sudah tersedia di Windows 10/11).
   - **macOS:** `xcode-select --install`

## 2. Menjalankan & Build

```bash
cd ~/kotaromiyabi
npm install
npm run tauri dev      # Mode pengembangan
npm run tauri build    # Build installer (.exe / .msi / .dmg / .AppImage / .deb)
```

Hasil installer tersedia di `src-tauri/target/release/bundle/`.

## Cara Menggunakan di Desktop

- **Pindahkan posisi robot ke mana saja:** Klik, tahan, dan geser langsung pada **kepala robot** (atau pada header chat saat terbuka).
- **Buka/tutup chat Kotaromiyabi:** Klik **dagu robot** (ikon panah `⌄`) — jendela otomatis menyesuaikan (`320×275` ↔ `360×610`).
- **Atur API Key, Model & Suara Bicara (Edge Neural TTS):** Klik ikon **⚙** di pojok kanan header chat. Default langsung memakai **Edge Neural TTS (`id-ID-GadisNeural` / `id-ID-ArdiNeural`)** yang tertanam di backend `.exe` (gratis, natural, *real-time lip-sync*, tanpa server/Docker tambahan) dengan fallback otomatis ke suara Windows jika offline, serta opsi **TTS API (OpenAI-compatible / Kokoro / ElevenLabs)**.
- **Konteks AI dari MCP Server (+ Auto OAuth Login):** Di panel **⚙**, isi kolom **Alamat MCP** (transport *Streamable HTTP*, mis. `http://localhost:8000/mcp`) lalu klik **Hubungkan**. Jika MCP server atau tool (seperti `cpa_whoami`) membutuhkan autentikasi, Kotaromiyabi otomatis mengarahkan login di browser (OAuth 2.1 + PKCE + Dynamic Client Registration + callback lokal), menyimpan token sesi, dan mengecek ulang tool secara otomatis. Tersedia juga tombol **🔑 Login** di panel **⚙** untuk login ulang kapan saja.
- **Layar Visor OLED (Musik, Jam & Keterangan):** Arahkan kursor ke kepala robot lalu klik **🖥** untuk mengganti mode visor (*Auto* → *Selalu Layar* → *Selalu Wajah*). Saat memutar lagu di **Spotify (Brave)** atau **OpenTubeX**, visor otomatis menampilkan judul lagu, artis, equalizer, serta tombol sentuh **⏮ ⏯ ⏭** langsung di layar bot.
- **Perintah Cepat di Chat/Suara:** `buka spotify`, `putar lagu <judul> di spotify`, `pause`, `play`, `next`, `prev`, `lagu apa ini`, `mode layar`, `mode wajah`, `tampilkan di layar: <teks>`, `hapus layar`.
- **Pin Always-on-Top / Mute Suara / Tutup:** Arahkan kursor ke kepala robot agar tombol mini **🖥**, **🔊**, **📌**, dan **✕** muncul.

> **Catatan Linux Wayland:** Jika *always-on-top* dibatasi oleh compositor Wayland, jalankan dengan `GDK_BACKEND=x11 npm run tauri dev`.
