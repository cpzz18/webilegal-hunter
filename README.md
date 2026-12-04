# judol-hunter

Tool Python untuk mengumpulkan, memverifikasi, dan menyaring kandidat situs ilegal yang menargetkan pengguna di Indonesia (judi online, phishing, pinjol ilegal, dan situs `.id`/kampus/pemerintah yang disusupi). Hasil valid otomatis masuk ke console monitoring web dan tersimpan ke file lokal `data/ready_links.csv` serta `data/ready_links.txt`.

## Fitur Utama

- **Collector Pasif Multi-Sumber & Multi-Key Failover:** Mengambil kandidat dari URLScan (query terkunci konteks Indonesia) dengan **rotasi banyak API key `urlscan.io` otomatis** saat key aktif terkena limit/ditolak, pivot IP non-CDN, CertStream CT logs, seed manual, dan ekspansi bio-link aggregator 1-hop (`heylink.me`, `heylink.id`, `linktr.ee`, `desty.page`, `sflink.ink`, dll.) dengan pengaman anti-loop & backpressure antrean.
- **Filter Ketat Wajib Indonesia (Hybrid 2-Lapis):** Situs yang memiliki sinyal bahasa/pembayaran/domain Indonesia eksplisit lolos cepat secara deterministik (Fast-Track), situs asing langsung ditolak, dan kandidat abu-abu/SPA diteruskan ke AI.
- **One-Time Startup Cleanup:** Saat server dijalankan (`make dev` / `judol-hunter serve`), database dan file `ready_links.csv`/`ready_links.txt` otomatis diaudit 1 kali di awal untuk membuang link non-Indonesia lama dan mengoreksi kategori historis yang keliru.
- **Multi-Model AI Failover:** Urutan otomatis `DeepSeek -> Gemini -> 9Router -> xAI Grok -> Groq`. Mendukung daftar model cadangan per provider (dipisah koma) dan menahan kandidat di `needs_ai` bila seluruh model sedang cooldown.
- **Console Monitoring Real-Time & Inbox Notifikasi Persisten:** Menampilkan funnel pipeline, metrik `Verifier: ON · N cek`, kesehatan failover AI, yield per sumber, **Temuan terbaru** (`AI` / `Fast-Track`), **Copy 20 link berikutnya** + **Undo 20**, serta popup pojok kanan atas & modal **Inbox Notif** yang tersimpan permanen di SQLite (lengkap dengan timestamp & status dibaca) **khusus saat API AI (`HTTP 429`) atau URLScan (`HTTP 429`/`402`/`401`/`403`/gagal total) bermasalah**.
- **Output Otomatis CSV & TXT + Cek Duplikat Sheets:** Menulis hasil valid ke `data/ready_links.csv` dan `data/ready_links.txt` (jeda 1 baris kosong setiap 20 tautan) serta mendukung sinkronisasi hingga 4 Google Sheets opsional.

## Arsitektur Singkat

- `judol_hunter/domain/` — Kanonisasi URL, whitelist resmi/berita, deteksi target Indonesia, dan scoring HTML 1-pass + filter outlink anti-loop.
- `judol_hunter/storage/` — SQLite WAL (`repository.py`) dengan covering index (`status`, `source`, `category`), tabel persisten `notifications`, `cleanup.py`, `prune_snowball_backlog()`, dan sink file atomik (`csv_sink.py`).
- `judol_hunter/services/` — Collector OSINT + `UrlscanKeyPool` failover, HTTP verifier dengan DoH (Cloudflare/Google fallback) + session pooling + timeout per-URL, failover client AI, dan `WorkerCoordinator`.
- `judol_hunter/api/` & `judol_hunter/web/` — Server FastAPI (`/api/*`, `/static/*`) dan frontend console (`index.html`, `styles.css`, `app.js`).

## Instalasi & Pengaturan `.env`

Membutuhkan **Python 3.11 atau lebih baru** (disarankan Python 3.12–3.14).

### 1. Linux / macOS

```bash
make install
```

Perintah di atas membuat `.venv`, memasang dependensi dari `pyproject.toml`, dan menyalin `.env.example` ke `.env` jika belum ada.

### 2. Windows (PowerShell)

Windows tidak membutuhkan `make`. Jalankan langsung di **PowerShell** dari folder root project:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\pip.exe install -e ".[dev]"
if (!(Test-Path .env)) { Copy-Item .env.example .env }
```

*(Jika `py` launcher yang tersedia di Windows, gunakan `py -3 -m venv .venv`. Bila memakai aktivasi `.venv\Scripts\Activate.ps1` dan terkena blokir ExecutionPolicy, jalankan `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` sekali terlebih dahulu, atau panggil executable langsung lewat `.venv\Scripts\...` seperti contoh di bawah.)*

### 3. Mengisi API Key di `.env`

Buka file `.env`, lalu isi API key URLScan (opsional, boleh banyak key untuk rotasi failover otomatis) dan provider AI yang digunakan:

```env
# Opsional: 1 atau banyak API key urlscan.io (pisah koma untuk failover otomatis saat limit)
HUNTER_URLSCAN_API_KEY=key_pertama,key_kedua

# Provider AI (isi yang dipakai saja, biarkan yang lain kosong)
DEEPSEEK_API_KEY=
GEMINI_API_KEY=
NINEROUTER_API_KEY=
GROK_API_KEY=
GROQ_API_KEY=
```

*(Alias `HUNTER_URLSCAN_API_KEYS=` juga didukung dan digabung otomatis dengan `HUNTER_URLSCAN_API_KEY=`.)*

Daftar variabel provider & model default:

| Provider | API Key | Variabel Model (pisah koma untuk failover) | Base URL Opsional |
| --- | --- | --- | --- |
| DeepSeek | `DEEPSEEK_API_KEY` | `DEEPSEEK_MODEL` (`deepseek-chat,deepseek-reasoner`) | `DEEPSEEK_BASE_URL` |
| Gemini | `GEMINI_API_KEY` | `GEMINI_MODEL` (`gemini-3.5-flash-lite,gemini-flash-lite-latest,gemini-3.1-flash-lite`) | — |
| 9Router | `NINEROUTER_API_KEY` | `NINEROUTER_MODEL` (`combo/free`) | `NINEROUTER_BASE_URL` |
| xAI Grok | `GROK_API_KEY` | `GROK_MODEL` (`grok-3-mini`) | `GROK_BASE_URL` |
| Groq | `GROQ_API_KEY` | `GROQ_MODEL` (`openai/gpt-oss-120b,qwen/qwen3.8-27b,openai/gpt-oss-20b`) | — |

> **Keamanan:** Jangan pernah commit `.env` atau folder `data/` ke Git (keduanya sudah masuk `.gitignore`). Jika menjalankan dari ISP Indonesia yang memblokir situs judol via DNS/TrustPositif, pasang proxy SOCKS5/HTTP (misalnya Cloudflare WARP lokal) pada `HUNTER_PROXY_URL`.

## Cek AI & Menjalankan

### Linux / macOS

```bash
# Cek kesiapan model AI
make check-ai

# Jalankan dashboard web (http://127.0.0.1:8080)
make dev

# Jalankan seluruh unit & API tests
make test
```

Perintah CLI tambahan di Linux/macOS:

```bash
.venv/bin/judol-hunter scrape --certstream-seconds 60
.venv/bin/judol-hunter verify
.venv/bin/judol-hunter purge-non-id --dry-run
.venv/bin/judol-hunter prune-snowball --dry-run
.venv/bin/judol-hunter import daftar_url.txt
.venv/bin/judol-hunter exclude link_sudah_lapor.txt
```

### Windows (PowerShell)

```powershell
# Cek kesiapan model AI
.venv\Scripts\judol-hunter.exe check-ai

# Jalankan dashboard web (buka http://127.0.0.1:8080 di browser)
.venv\Scripts\judol-hunter.exe serve

# Jalankan seluruh unit & API tests
.venv\Scripts\python.exe -m pytest -v
```

Perintah CLI tambahan di Windows:

```powershell
.venv\Scripts\judol-hunter.exe scrape --certstream-seconds 60
.venv\Scripts\judol-hunter.exe verify
.venv\Scripts\judol-hunter.exe purge-non-id --dry-run
.venv\Scripts\judol-hunter.exe prune-snowball --dry-run
.venv\Scripts\judol-hunter.exe prune-snowball --all-snowball
.venv\Scripts\judol-hunter.exe import daftar_url.txt
.venv\Scripts\judol-hunter.exe exclude link_sudah_lapor.txt
```

Setelah server berjalan, buka `http://127.0.0.1:8080` lalu klik **Start auto-scraper** untuk memulai penemuan & verifikasi otomatis. Hasil valid tersimpan di folder lokal `data/`.
