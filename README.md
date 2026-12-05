# judol-hunter

Tool Python untuk mengumpulkan, memverifikasi, dan menyaring kandidat situs ilegal yang menargetkan pengguna di Indonesia (judi online, phishing, pinjol ilegal, dan situs `.id`/kampus/pemerintah yang disusupi). Hasil valid otomatis masuk ke console monitoring web dan tersimpan ke file lokal `data/ready_links.csv` serta `data/ready_links.txt`.

> **Panduan Tim Hackathon 303 (4 Orang):** lihat pembagian peran, jadwal shift 24 jam, template abuse report, aturan screenshot anti-`[DQ]`, dan contoh 20/20 poin di [docs/TEAM_PLAYBOOK_HACKATHON_303.md](docs/TEAM_PLAYBOOK_HACKATHON_303.md).

## Fitur Utama

- **Collector Pasif Multi-Sumber & Multi-Key Failover:** Mengambil kandidat dari URLScan (query terkunci konteks Indonesia) dengan **rotasi banyak API key `urlscan.io` otomatis** saat key aktif terkena limit/ditolak, pivot IP non-CDN, CertStream CT logs, seed manual, dan ekspansi bio-link aggregator 1-hop (`heylink.me`, `heylink.id`, `linktr.ee`, `desty.page`, `sflink.ink`, dll.) dengan pengaman anti-loop & backpressure antrean.
- **Filter Ketat Wajib Indonesia (Hybrid 2-Lapis):** Situs yang memiliki sinyal bahasa/pembayaran/domain Indonesia eksplisit lolos cepat secara deterministik (Fast-Track), situs asing langsung ditolak, dan kandidat abu-abu/SPA diteruskan ke AI.
- **One-Time Startup Cleanup:** Saat server dijalankan (`make dev` / `judol-hunter serve`), database dan file `ready_links.csv`/`ready_links.txt` otomatis diaudit 1 kali di awal untuk membuang link non-Indonesia lama dan mengoreksi kategori historis yang keliru.
- **Multi-Model AI Failover & Netra Uncensored (30 RPM):** Urutan otomatis `Netra -> DeepSeek -> Gemini -> 9Router -> xAI Grok -> Groq`. Preset wajib Hackathon 303 memakai `deepseek/deepseek-v4.1-flash:uncensored` lewat `https://api.netraruntime.com/v1` dengan sliding-window rate limiter 24 RPM (aman di bawah 30 RPM).
- **Cluster Finder & Dossier Builder (Hackathon 303):** Mengelompokkan kandidat aktif lintas sinyal independen (favicon `mmh3`, Tracker ID `G-`/`GTM-`/`ca-pub-`/Pixel, `crt.sh` SAN, origin IP), menganalisis halaman publik tanpa mengambil berkas konfigurasi atau data privat, menerima banyak gambar bukti dan beberapa tiket abuse dengan status/hasil per jalur, melacak kuota `4 klaster / 60 submit / jeda 5 menit / maks 5 revisi`, lalu mengekspor **`claims.json`** dan **`dossier.pdf`** (*text layer*, ≤ 25 MB, `evidence_page` eksak) ke `data/dossiers/`.
- **Import Klaster Persisten:** Impor `.xlsx`, `.csv`, `.tsv`, `.txt`, atau `.json` disimpan di tabel SQLite `imported_clusters` dan `imported_cluster_members`, tersedia kembali setelah restart, dan dapat menjadi konteks investigasi serta dossier. Hanya domain yang dipilih yang diinvestigasi; anggota lain dicantumkan sebagai data sumber yang belum diverifikasi dan tidak otomatis menjadi `cluster_claim` atau menambah skor.
- **Evidence-Aware Pre-Flight Guard & Auto-Load Revisi:** UI dan API memblokir klaim yang belum memenuhi bukti prasyarat, termasuk dua jalur tindakan aktif dan bukti terpisah untuk `ACT_MULTIRAIL`. File dan tiket lama dipertahankan pada revisi. AI yang tidak tercatat ditampilkan sebagai tidak diketahui; waktu pembuatan dossier dibedakan dari waktu observasi.
- **Tool Gabung Data Scraping Anti-Duplikat (`merge`):** Menggabungkan hasil scraping teman dari file **`.xlsx`** (zero dependency, termasuk multi-sheet & hyperlink), **`.csv`/`.tsv`**, **`.txt`/`.log`/`.md`**, **`.json`/`.jsonl`**, **`.db`/`.sqlite`** (mode read-only + merge `domain_fingerprints`), atau 1 folder sekaligus ke `data/hunter.db`, dengan pengecekan duplikat **sebelum masuk DB** dan runner praktis via `Makefile` maupun `hunter.bat` di Windows.
- **Console Monitoring Real-Time & Inbox Notifikasi Persisten:** Menampilkan funnel pipeline, metrik `Verifier: ON · N cek`, kesehatan failover AI, yield per sumber, **Temuan terbaru** (`AI` / `Fast-Track`), **Copy 20 link berikutnya** + **Undo 20**, serta popup pojok kanan atas & modal **Inbox Notif** yang tersimpan permanen di SQLite (lengkap dengan timestamp & status dibaca) **khusus saat API AI (`HTTP 429`) atau URLScan (`HTTP 429`/`402`/`401`/`403`/gagal total) bermasalah**.
- **Output Otomatis CSV & TXT + Cek Duplikat Sheets:** Menulis hasil valid ke `data/ready_links.csv` dan `data/ready_links.txt` (jeda 1 baris kosong setiap 20 tautan) serta mendukung sinkronisasi hingga 4 Google Sheets opsional.

## Arsitektur Singkat

- `judol_hunter/domain/` — Kanonisasi URL, whitelist resmi/berita, deteksi target Indonesia, scoring HTML 1-pass, favicon `mmh3`, ekstraktor tracker/payment/legal, katalog Lampiran A (`fingerprint.py`), dan aturan Pre-Flight Guard (`dossier_guard.py`).
- `judol_hunter/storage/` — SQLite WAL (`repository.py`) dengan covering index, helper pre-check dedup DB, tabel persisten `notifications`, `domain_fingerprints`, `imported_clusters`, `imported_cluster_members`, `dossiers`, `cleanup.py`, `prune_snowball_backlog()`, dan sink file atomik (`csv_sink.py`).
- `judol_hunter/services/` — Collector OSINT + `UrlscanKeyPool`, HTTP verifier DoH + session pooling, failover AI (`netra` 30 RPM), `DomainInvestigator`, `DossierBuilder` (`fpdf2`), penggabung data multi-format (`merger.py`), dan `WorkerCoordinator`.
- `judol_hunter/api/` & `judol_hunter/web/` — Server FastAPI (`/api/*`, `/static/*`) dan frontend console (`index.html`, `styles.css`, `app.js`).
- `Makefile` & `hunter.bat` — Runner terminal lintas OS untuk instalasi, dashboard, AI check, testing, dan `merge` data scraping tim.

## Instalasi & Pengaturan `.env`

Membutuhkan **Python 3.11 atau lebih baru** (disarankan Python 3.12–3.14).

### 1. Linux / macOS

```bash
make install
```

Perintah di atas membuat `.venv`, memasang dependensi dari `pyproject.toml`, dan menyalin `.env.example` ke `.env` jika belum ada.

### 2. Windows (CMD / PowerShell)

Cara tercepat di Windows (tanpa perlu install `make` dan tanpa kendala ExecutionPolicy PowerShell):

```bat
hunter.bat install
```

Atau jalankan manual di **PowerShell** dari folder root project:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\pip.exe install -e ".[dev]"
if (!(Test-Path .env)) { Copy-Item .env.example .env }
```

*(Jika `py` launcher yang tersedia di Windows, gunakan `py -3 -m venv .venv`. Bila memakai aktivasi `.venv\Scripts\Activate.ps1` dan terkena blokir ExecutionPolicy, jalankan `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` sekali terlebih dahulu, atau gunakan `hunter.bat` / `.venv\Scripts\...` secara langsung.)*

### 3. Mengisi API Key di `.env`

Buka file `.env`, lalu isi API key URLScan (opsional, boleh banyak key untuk rotasi failover otomatis) dan provider AI yang digunakan:

```env
# Wajib Hackathon 303: Netra DeepSeek Uncensored + Profil Tim
NETRA_API_KEY=
HUNTER_TEAM_NAME=Garuda Null
HUNTER_TEAM_CONTACT=ketua@example.com

# Opsional: 1 atau banyak API key urlscan.io (pisah koma untuk failover otomatis saat limit)
HUNTER_URLSCAN_API_KEY=key_pertama,key_kedua

# Provider AI Cadangan (kosongkan saat lomba agar seluruh request tercatat ke Netra)
DEEPSEEK_API_KEY=
GEMINI_API_KEY=
NINEROUTER_API_KEY=
GROK_API_KEY=
GROQ_API_KEY=
```

Isi `HUNTER_TEAM_CONTACT` dengan email kontak tim yang benar. Setelah mengubah `.env`, restart server. Aplikasi mencari `.env` di root proyek; variabel proses yang tidak kosong diprioritaskan daripada nilai di file.

*(Alias `HUNTER_URLSCAN_API_KEYS=` juga didukung dan digabung otomatis dengan `HUNTER_URLSCAN_API_KEY=`.)*

Daftar variabel provider & model default:

| Provider | API Key | Variabel Model (pisah koma untuk failover) | Base URL Opsional |
| --- | --- | --- | --- |
| Netra (Wajib Lomba) | `NETRA_API_KEY` | `NETRA_MODEL` (`deepseek/deepseek-v4.1-flash:uncensored`) | `NETRA_BASE_URL` (`https://api.netraruntime.com/v1`) |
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

# Gabung hasil scraping teman (.xlsx, .csv, .txt, .json/.jsonl, .db, atau folder) tanpa duplikat:
make merge-dry INPUT=kiriman_teman.xlsx
make merge INPUT=kiriman_teman.xlsx
make merge-root INPUT="file1.xlsx folder_teman/"
```

### Windows (Wrapper `hunter.bat` di CMD / PowerShell)

Di Windows tersedia wrapper `hunter.bat` (tanpa perlu install `make` dan tanpa blokir ExecutionPolicy):

```bat
hunter.bat install
hunter.bat dev
hunter.bat check-ai
hunter.bat test
hunter.bat merge-dry kiriman_teman.xlsx
hunter.bat merge kiriman_teman.xlsx
hunter.bat merge-root file1.xlsx hunter_teman.db
```

Perintah PowerShell langsung lewat `.venv\Scripts\` juga tetap didukung:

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
.venv\Scripts\judol-hunter.exe merge kiriman_teman.xlsx --dry-run
```

## Menggabungkan Data Scraping Tim (`merge`)

Untuk memperbesar stok kandidat **Cluster Finder** dari hasil scraping anggota tim lain tanpa mengotori `data/hunter.db` dengan URL ganda:

### Cara Kerja Anti-Duplikat
1. **Normalisasi seragam:** Setiap URL dibersihkan lewat `normalize_url()` (menyamakan `http`/`https`, `www.`, huruf besar/kecil, trailing slash) dan disaring dari situs resmi/dilindungi (`whitelist.py`).
2. **Dedup antar-input:** URL sama yang muncul berulang kali di satu atau beberapa file teman otomatis disaring (`duplicate_in_input`).
3. **Pre-check DB sebelum masuk (`duplicate_in_db`):** Tool mengecek `data/hunter.db` terlebih dulu across semua status (`discovered`, `queued`, `submitted`, `excluded`, `rejected_local`, `dead`) sehingga URL yang sudah pernah diproses atau dibuang tidak dimasukkan ulang.
4. **Siap verifikasi ulang:** Kandidat baru dari merge masuk berstatus `discovered` (data `queued`/`submitted` dari `.db` teman mendapat `priority_boost = 15.0`) agar segera diverifikasi ulang dan menjaga `found_at` tetap segar (`< 24 jam`).

### Format yang Didukung

| Format | Ekstensi | Catatan Ekstraksi |
| --- | --- | --- |
| Excel Spreadsheet | `.xlsx` | Pure Python tanpa dependency tambahan (`openpyxl` tidak dibutuhkan); membaca seluruh sheet, *shared strings*, *inline strings*, dan **external hyperlink** sel. |
| CSV / TSV | `.csv`, `.tsv` | Otomatis memakai kolom URL/domain (`url`, `submit_url`, `link`, `domain`, `host`, `canonical_key`), atau memindai seluruh sel bila tanpa header cocok. |
| Teks / Log | `.txt`, `.log`, `.md` | Mengekstrak seluruh URL dan domain dari daftar baris, catatan, atau log chat. |
| JSON / JSONL | `.json`, `.jsonl` | Mendukung list string, list objek, objek bersarang, maupun format baris JSONL. |
| SQLite Database | `.db`, `.sqlite`, `.sqlite3` | Dibuka dalam mode **read-only**; hanya mengambil status aktif (`discovered`, `queued`, `submitted`, `needs_ai`) serta menggabungkan tabel `domain_fingerprints` secara aman (`INSERT OR IGNORE`). |
| Folder | `<direktori>` | Memindai semua file berformat di atas secara rekursif (otomatis melewati file DB target `hunter.db`). |

### Perintah Siap Pakai & Opsi

```bash
# Linux / macOS (Makefile)
make merge-dry INPUT=kiriman_teman.xlsx          # Preview angka tanpa mengubah hunter.db
make merge INPUT=kiriman_teman.xlsx              # Gabung 1 file (.xlsx / .csv / .txt / .json / .db)
make merge INPUT="teman1.xlsx teman2.db folder/" # Gabung banyak file & folder sekaligus
make merge-root INPUT=kiriman_teman.xlsx         # Ketat: lewati jika root_domain sudah ada di DB

# CLI langsung (lintas OS) dengan opsi lanjutan
.venv/bin/judol-hunter merge kiriman_teman.xlsx \
  --source scrape_mbr2 \
  --export-new data/hanya_url_baru.txt \
  --dedup-root \
  --no-fingerprints
```

```bat
:: Windows (CMD / PowerShell tanpa perlu install make)
hunter.bat merge-dry kiriman_teman.xlsx
hunter.bat merge kiriman_teman.xlsx
hunter.bat merge file1.xlsx file2.csv folder_teman
hunter.bat merge-root kiriman_teman.xlsx --export-new data\hanya_url_baru.csv
```

Setelah server berjalan, buka `http://127.0.0.1:8080` lalu klik **Start auto-scraper** untuk memulai penemuan & verifikasi otomatis. Hasil valid tersimpan di folder lokal `data/`.
