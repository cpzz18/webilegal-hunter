# judol-hunter

Tool Python untuk mengumpulkan dan memverifikasi kandidat situs ilegal yang menargetkan pengguna Indonesia, termasuk judi online, phishing, pinjol ilegal, dan situs resmi yang disusupi. Hasil verifikasi masuk ke dashboard dan file lokal untuk ditinjau sebelum ditindaklanjuti.

## Fitur

- Mengumpulkan kandidat dari URLScan, CertStream, seed manual, dan pivot IP.
- Memverifikasi halaman dengan pemeriksaan lokal, lalu mengirim kandidat yang masih ambigu ke AI.
- Mendukung beberapa model per provider. Model berikutnya hanya dicoba jika model sebelumnya gagal.
- Menahan kandidat di `needs_ai` saat semua model AI gagal agar dapat dicoba lagi setelah provider pulih.
- Menampilkan peringatan di dashboard untuk model gagal, cache file yang berubah dari luar aplikasi, dan Google Sheets yang perlu disinkronkan.
- Menulis hasil ke `data/ready_links.csv` dan `data/ready_links.txt`. TXT diberi satu baris kosong setiap 20 tautan.
- Memeriksa duplikat terhadap maksimal empat Google Sheets opsional.

Provider AI dicoba sesuai urutan DeepSeek, Gemini, 9Router, xAI Grok, lalu Groq. Provider tanpa API key akan dilewati.

## Instalasi

Membutuhkan Python 3.11 atau lebih baru.

```bash
make install
```

`make install` membuat virtualenv, memasang dependensi, dan menyalin `.env.example` ke `.env` jika file itu belum ada. Buat API key di dashboard provider yang ingin dipakai, lalu isi variabel yang sesuai di `.env`. Contohnya:

```env
DEEPSEEK_API_KEY=
GEMINI_API_KEY=
NINEROUTER_API_KEY=
GROK_API_KEY=
GROQ_API_KEY=
```

Isi hanya key provider yang digunakan; biarkan yang lain kosong. Nama model dan base URL (jika didukung) diatur dengan variabel berikut:

| Provider | API key | Model | Base URL opsional |
| --- | --- | --- | --- |
| DeepSeek | `DEEPSEEK_API_KEY` | `DEEPSEEK_MODEL` | `DEEPSEEK_BASE_URL` |
| Gemini | `GEMINI_API_KEY` | `GEMINI_MODEL` | — |
| 9Router | `NINEROUTER_API_KEY` | `NINEROUTER_MODEL` | `NINEROUTER_BASE_URL` |
| xAI Grok | `GROK_API_KEY` | `GROK_MODEL` | `GROK_BASE_URL` |
| Groq | `GROQ_API_KEY` | `GROQ_MODEL` | — |

Pilih ID model yang tersedia di provider dan gunakan key dari provider yang sama. Grok (xAI) dan Groq adalah provider terpisah. Untuk memakai beberapa model sebagai cadangan, pisahkan ID model dengan koma, misalnya `GEMINI_MODEL=model-utama,model-cadangan`. Katalog model dan akses API dapat berbeda menurut akun.

Jalankan pemeriksaan berikut sebelum menyalakan worker:

```bash
make check-ai
```

Perintah ini mengecek katalog `/models` dan mengirim prompt uji kecil ke setiap model yang dikonfigurasi. Hasilnya menunjukkan model yang siap dipakai, tidak tersedia, atau gagal autentikasi/koneksi. Jika tidak ada API key, tool tetap dapat berjalan dengan fallback lokal.

Simpan key hanya di `.env`. File ini sudah diabaikan oleh Git; jangan commit atau membagikan API key. Jika key terlanjur terlihat di screenshot, chat, atau repositori, cabut key tersebut dan buat yang baru.

## Menjalankan

Jalankan server lokal dengan:

```bash
make dev
```

Buka <http://127.0.0.1:8080>. Target `dev` hanya menyalakan server. Tekan **Start Auto-Scraper** di dashboard untuk memulai worker dan collector.

Perintah CLI lain:

```bash
.venv/bin/judol-hunter scrape --certstream-seconds 60
.venv/bin/judol-hunter verify
.venv/bin/judol-hunter import daftar_url.txt
.venv/bin/judol-hunter exclude link_teman.txt
```

Database, CSV, dan TXT disimpan lokal di folder `data/` secara default. Lokasi file, port server, proxy, interval scraping, dan konfigurasi provider dapat diubah lewat `.env`; lihat `.env.example`.

## Pengujian

```bash
make test
```
