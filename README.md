# Kotaromiyabi — Aplikasi Desktop Melayang via Tauri v2

Aplikasi asisten AI desktop melayang (*always-on-top*, tanpa bingkai, latar transparan) berbasis **2D SVG ringan** dan **Tauri v2**.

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

## Cara Menggunakan Saat Melayang di Desktop

- **Pindahkan posisi robot:** Klik dan tahan badge **"Kotaromiyabi 2D Lite"** di kiri atas lalu geser ke posisi layar mana saja.
- **Buka/tutup chat Kotaromiyabi:** Klik **dagu robot** (ikon panah `⌄`) — tinggi jendela otomatis menyesuaikan (`380×365` ↔ `420×660`).
- **Tampilkan/sembunyikan Panel Kontrol (Status, 14 Ekspresi, API Key, Pomodoro, Catatan):** Klik tombol **Mode Widget / Tampilkan Panel** (`860×620`).
- **Pin Always-on-Top:** Klik tombol **📌** di kanan atas.
- **Ganti Latar / Suara / Tutup:** Klik **🌙/🪟**, **🔊**, atau **✕** di kanan atas.

> **Catatan Linux Wayland:** Jika *always-on-top* dibatasi oleh compositor Wayland, jalankan dengan `GDK_BACKEND=x11 npm run tauri dev`.
