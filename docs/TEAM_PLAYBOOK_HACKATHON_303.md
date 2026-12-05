# Playbook Tim: Hackathon 303 (IMPHNEN: Berantas Web Ilegal di Indo)

> Catatan Jadwal Resmi: Selalu cek countdown live di dashboard `imphnen.dev` dan pengumuman grup WhatsApp peserta. Handbook v1.0 mencantumkan jendela submit `5 Des 00.00 - 6 Des 00.00 WIB`, sementara deck revisi mencantumkan `Minggu, 6 Des 00.01 - 23.59 WIB`. Gunakan alur kerja di bawah ini untuk jendela submit 24 jam penuh.

---

## 1. Aturan Menang dalam 1 Menit

Penilaian berfokus pada kualitas dan kelengkapan bukti per klaster operator, jadi tim tidak perlu mengejar jumlah link sebanyak mungkin:

| Aturan | Nilai / Batas Resmi | Dampak Strategi Tim |
| --- | --- | --- |
| Isi 1 submission | `seed_domain` + `claims.json` + `1 dossier.pdf` | Semua bukti masuk ke 1 PDF (*text layer* aktif, maks 25 MB). |
| Jeda submit baru | 5 menit per submission baru | Antrekan domain terbaik agar jatah submit tidak terbuang. |
| Batas poin per klaster | Cap 20 poin per klaster | Setelah mentok 20 poin di 1 klaster, pindah cari klaster operator lain. |
| Klaster dihitung penuh | 4 klaster pertama (`x1,0` = maks 80 poin) | Klaster ke-5 dst. bernilai `x0,5` (maks +10 poin/klaster). Prioritaskan 4 klaster paling lengkap lebih dulu. |
| Batas submission penuh | 60 submission (`x1,0`), setelahnya `x0,5` | Prioritaskan 8 sampai 15 submission yang lengkap ketimbang 60 submission yang dangkal. |
| Duplikat klaster | Kredit konfirmasi `0,1x` (maks 5 poin) | Jangan kirim domain kedua dari operator atau klaster yang sama sebagai submission baru; gabungkan ke `cluster_claim` di 1 dossier. |
| Revisi bukti | Maks 5x per submission, tanpa memotong jeda 5 menit | Kirim v1 lebih awal untuk mengunci hak pelapor pertama klaster, lalu tambah bukti pembayaran dan tiket abuse di v2-v5 (bukti lama tidak boleh dihapus saat revisi). |
| AI Wajib | `deepseek/deepseek-v4.1-flash:uncensored` via `https://api.netra.sh/v1` (batas 30 RPM) | Wajib dipakai dan tercatat di `ai_used` serta bagian Metode dossier. Model luar tanpa jejak Netra berisiko diskualifikasi. |
| Umur temuan (`found_at`) | Maksimal mundur 24 jam dari waktu submit | Domain lama di `data/hunter.db` tetap sah asalkan di-reverify via `Investigasi` supaya `found_at` baru dan terbukti masih aktif. |

---

## 2. Pembagian Peran Tim (`mbr1` - `mbr4`)

| Inisial | Peran Utama | Tanggung Jawab Harian |
| --- | --- | --- |
| `mbr1` | Ketua, QA, & Submitter Gatekeeper | Memegang satu-satunya akses submit ke portal `imphnen.dev`, menjaga jeda 5 menit, mengaudit ketat Lampiran C sebelum upload, menjalankan `webilegal-hunter` sebagai host utama API Netra, dan memantau backup ke Google Drive tim. |
| `mbr2` | Tech Hunter & Cluster Operator | Menjalankan Cluster Finder (`Scan klaster`) dan `Investigasi` di `webilegal-hunter` pada stok 8.000+ URL `hunter.db`, memastikan klaster melintasi >= 2 kelas sinyal independen (`favicon mmh3`, Tracker `G-`/`GTM-`/`ca-pub-`, `crt.sh` SAN), serta mengecek expose read-only (`/.env`, `/.git/config`, `laravel.log`, `.js.map`). |
| `mbr3` | Payment & Screenshot Specialist | Membuka situs target di browser asli, masuk halaman `/deposit` (termasuk membuat akun dummy bila perlu) untuk mencatat rekening bank, e-wallet, QRIS/NMID, dan prefix VA, menangkap rantai redirect iklan di tab DevTools -> Network, lalu mengirim screenshot lengkap dengan bar URL dan jam OS. |
| `mbr4` | Abuse & Impact Tracker | Mengirim laporan resmi ke email abuse registrar, hosting, Cloudflare Abuse, dan Komdigi (`aduankonten.id`) memakai alamat abuse temuan tool. Menyimpan nomor tiket (`ref_id`), screenshot konfirmasi tiket, lalu memantau balasan (`ACT_ACK` +4) dan domain tumbang (`ACT_NXDOMAIN`/`ACT_BLOCK` +5) untuk revisi v2-v5. |

---

## 3. Jadwal Shift 24 Jam (Semua Anggota Istirahat 6-7 Jam)

Pembagian shift ini menjaga kondisi tim tetap segar sehingga tidak salah mengetik `evidence_page` atau lupa verifikasi:

| Jam (WIB) | Yang Aktif | Fokus Tugas |
| --- | --- | --- |
| 00:00 - 04:00 *(Sprint Pembukaan)* | `mbr1`, `mbr2`, `mbr3`, `mbr4` | 1. Cek `NETRA_API_KEY` lewat `check-ai`.<br>2. `mbr2` jalankan `Scan klaster` di `hunter.db`, kunci 4 klaster unik terbaik (>=10 domain) di Google Sheet Papan Klaster.<br>3. Kirim v1 untuk Klaster #1-#2 dan `mbr4` kirim laporan abuse awal supaya sempat dibalas dalam 24 jam. |
| 04:00 - 10:00 *(Shift A)* | `mbr1` + `mbr2` *(istirahat: `mbr3`, `mbr4`)* | `mbr2` ambil screenshot + `/deposit` untuk Klaster #3-#4 dan investigasi `DEEP_*`; `mbr1` rakit 4 klaster penuh (`4 x 20 = 80 poin`) dan submit tiap 5+ menit. |
| 10:00 - 11:00 *(Handover)* | Semua | Sinkronisasi Papan Klaster; cek email balasan tiket abuse dari laporan pagi (`ACT_ACK` +4). |
| 11:00 - 17:00 *(Shift B)* | `mbr3` + `mbr4` *(istirahat: `mbr1`, `mbr2`)* | Tambah bukti pembayaran `/deposit` (`PAY_*`) pada dossier yang belum lengkap, kirim laporan abuse gelombang #2, serta gali Klaster #5 s.d. #10 (`x0,5` = +10 poin/klaster), dengan draft disimpan di `webilegal-hunter` atau disubmit lewat koordinasi dengan `mbr1`. |
| 17:00 - 21:00 *(Gelombang Dampak)* | `mbr1`, `mbr2`, `mbr3`, `mbr4` | `mbr4` cek seluruh tiket abuse gelombang 1 dan 2 (balasan resmi `ACT_ACK` atau domain `NXDOMAIN`/`BLOCK`). Lakukan Revisi v2-v5 di `webilegal-hunter` (tanpa memotong jeda 5 menit) untuk menambah skor klaim `ACT_*`. |
| 21:00 - 23:59 *(Final Audit)* | Semua | Berhenti berburu klaster baru pukul 22:30. Audit semua submission terhadap Checklist Lampiran C, hapus klaim lemah yang rawan `[KOREKSI]`, lalu backup penuh folder `data/dossiers/` ke Google Drive tim sebagai arsip fase audit 6-14 Des. |

---

## 4. Template Papan Klaster Bersama (Google Sheet)

Buat 1 Google Sheet bersama berisi tabel ini. Selalu cek tabel sebelum menginvestigasi domain baru agar tidak ada klaster ganda:

| Cluster ID | Seed Domain | Favicon `mmh3` / Tracker ID | Jml Domain | Kelas Sinyal | PIC | Submission ID | Revisi | Tiket Abuse (`ref_id`) | Skor Cap | Status |
| --- | --- | --- | ---: | --- | --- | --- | --- | --- | ---: | --- |
| `CL-01` | `contoh-slot123.xyz` | `-1288473911` / `G-7XK9QW2LMP` | 12 | `konten, sertifikat, infra` | `mbr2` | `SUB-000001` | `2/5` | `HS-2291-XYZ` | `20/20` | Submitted |
| `CL-02` | `togelvip99.cfd` | `441920118` / `ca-pub-9918...` | 8 | `konten, sertifikat` | `mbr3` | `SUB-000002` | `1/5` | `NC-88120` | `18/20` | Draft Siap |

---

## 5. Cara Pakai `webilegal-hunter` untuk Hackathon 303

### A. Pengaturan `.env` saat Hari-H
Jalankan bot di 1 mesin utama milik `mbr1` atau `mbr2` supaya kuota 30 RPM Netra tidak berebut antar-laptop:

```env
# Wajib Hackathon 303
NETRA_BASE_URL=https://api.netra.sh/v1
NETRA_API_KEY=isi_api_key_netra_tim_anda
NETRA_MODEL=deepseek/deepseek-v4.1-flash:uncensored

HUNTER_TEAM_NAME=Nama Tim Anda
HUNTER_TEAM_CONTACT=ketua@emailanda.com
HUNTER_DOSSIER_DIR=data/dossiers

# Penting: kosongkan API key AI lain (GEMINI_API_KEY, GROQ_API_KEY, dll.)
# selama jam lomba agar 100% panggilan AI tercatat di log Netra!
```

Cek koneksi Netra sebelum mulai:
- Linux/macOS: `.venv/bin/judol-hunter check-ai`
- Windows PowerShell: `.venv\Scripts\judol-hunter.exe check-ai`

### B. Alur Pembuatan Dossier di Dashboard (`http://127.0.0.1:8080`)
1. Di panel bawah **Cluster & Dossier Builder (Hackathon 303)**, klik **Scan klaster**, pilih klaster dengan `>= 2` kelas sinyal, lalu klik **Investigasi**.
2. Tinjau draf otomatis. Tool akan memeriksa DNS `A`/`NS`, RDAP registrar dan email abuse, `crt.sh` SAN, `favicon mmh3`, tracker/ad network, probe read-only (`/.env`, `/.git/config`, log, `.js.map`), `/deposit`, serta menggunakan AI jika tersedia untuk menyusun ringkasan. Provider AI yang tidak tercatat tidak akan diklaim sebagai pemakaian.
3. Tambahkan bukti dari `mbr3` dan `mbr4`:
   - Upload satu atau beberapa gambar **Screenshot Utama**, **Screenshot Deposit**, dan **Screenshot Link Alternatif** sesuai bukti yang benar-benar ditemukan.
   - Tambahkan satu entri untuk setiap tiket/jalur abuse: **Jalur**, **Tujuan**, **Nomor Tiket (`ref_id`)**, **Status**, dan hasil tindakan jika sudah terverifikasi. Lampirkan bukti pada entri tiket yang tepat.
   - `ACT_MULTIRAIL` memerlukan minimal dua jalur berbeda yang masih aktif, masing-masing dengan nomor referensi dan bukti. `ACT_ACK` memerlukan status **Dibalas** serta bukti balasan; klaim hasil tindakan memerlukan status dan bukti hasil yang sesuai.
4. Periksa checklist `item_code` satu per satu; centang hanya klaim yang benar-benar didukung bukti. Saran otomatis bukan verifikasi. Persyaratan bukti wajib akan memblokir pembuatan dossier sampai dilengkapi; pantau badge **Estimasi: X/20 poin** dan pesan pre-flight.
5. Klik **Generate claims.json & dossier.pdf**. Semua berkas otomatis tersimpan di `data/dossiers/<submission_id>_<seed_domain>/` (`claims.json`, `dossier.pdf`, dan folder `evidence/`).
6. Upload `claims.json` dan `dossier.pdf` ke `imphnen.dev`, lalu klik **Tandai sudah submit (Jeda 5m)** di dashboard agar timer mundur berjalan otomatis.
7. Untuk revisi v2-v5 (tidak memotong jeda 5 menit), pilih `Revisi SUB-XXXXXX` di dropdown **Target penyimpanan**, tambahkan bukti/tiket atau perbarui status (bukti lama tetap tersimpan dan tiket yang sudah tercatat tidak dihapus), lalu klik **Generate** lagi. `found_at` hanya menunjukkan waktu observasi yang tersedia; `generated_at` mencatat waktu dossier dibuat.

---

## 6. Contoh Kasus Nyata: Mencapai Mentok 20/20 Poin

Misalkan `mbr2` menemukan klaster `contoh-slot123.xyz` (12 domain yang terhubung lewat favicon `-1288473911`, tracker `G-7XK9QW2LMP`, dan SAN sertifikat `crt.sh`). Urutan berikut menghasilkan 20/20 poin bersih:

| Langkah | PIC | Item yang Diklaim | Poin | Bukti Wajib di `dossier.pdf` |
| --- | --- | --- | ---: | --- |
| 1. Investigasi awal + screenshot beranda | `mbr2` | `EVID_BASIC`, `EVID_ACTIVE`, `EVID_KEYWORD`, `EVID_FINGERPRINT` | **4** | Header HTTP, IP/ASN/RDAP, permalink `urlscan`, screenshot utama ber-URL+jam. |
| 2. Temukan halaman `/link-alternatif` (7 mirror) | `mbr2` | `LINK_ALT` | **2** | Daftar >= 2 mirror + screenshot halaman link alternatif. |
| 3. Korelasi 12 domain lintas 3 kelas sinyal | `mbr2` | `KLASTER_SIG2`, `KLASTER_3`, `KLASTER_10` | **8** | Tabel domain dengan `mmh3`, tracker ID, SAN, IP/NS + catatan sinyal lemah. |
| 4. Audit iklan & pelacak di HTML | `mbr2` | `ADS_NETWORK`, `ADS_AUDIT` | **6** | AdSense `ca-pub-...`, `GA`/`GTM`, link `?clickid=` `sponsored`. |
| *(Total sementara setelah tahap 1-4)* | | | **20** | Sudah mencapai batas 20/20 sebelum bukti `/deposit` dan tiket abuse masuk. |
| 5. Tambah `/deposit` + Tiket Abuse *(Revisi v2)* | `mbr3`, `mbr4` | `PAY_BANK`, `PAY_QRIS`, `ACT_TICKET` | **+11** *(raw 31 -> tetap cap 20)* | Memperkuat paket bukti jika ada tim lain yang ikut melaporkan klaster yang sama. |

### Contoh `claims.json` Hasil Generator Tool
```json
{
  "submission_id": "SUB-000001",
  "team": "Nama Tim Anda",
  "seed_domain": "contoh-slot123.xyz",
  "category_claim": "judol",
  "found_at": "2026-12-06T09:15:00+07:00",
  "claims": [
    { "item_code": "EVID_BASIC", "evidence_page": 3 },
    { "item_code": "EVID_ACTIVE", "evidence_page": 3 },
    { "item_code": "EVID_KEYWORD", "evidence_page": 4 },
    { "item_code": "EVID_FINGERPRINT", "evidence_page": 4 },
    { "item_code": "LINK_ALT", "evidence_page": 4 },
    { "item_code": "KLASTER_SIG2", "evidence_page": 5 },
    { "item_code": "KLASTER_3", "evidence_page": 5 },
    { "item_code": "KLASTER_10", "evidence_page": 5 },
    { "item_code": "PAY_BANK", "evidence_page": 6 },
    { "item_code": "ADS_NETWORK", "evidence_page": 7 },
    { "item_code": "ACT_TICKET", "evidence_page": 9, "ref_id": "HS-2291-XYZ" }
  ],
  "cluster_claim": [
    "slot123-login.com",
    "slot123-rtp.net",
    "hoki123-slot.com"
  ],
  "tools_used": ["webilegal-hunter", "curl_cffi", "DoH", "crt.sh", "urlscan.io"],
  "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh"],
  "contact": "ketua@example.com"
}
```

---

## 7. Aturan Emas Screenshot & Hal yang Menyebabkan `[DQ]` / `[KOREKSI]`

- Setiap screenshot browser dari `mbr3` wajib memperlihatkan address bar URL lengkap serta jam dan tanggal di taskbar Windows/Linux, tanpa di-crop.
- Pelanggaran yang berujung `[DQ]` langsung:
  1. Mengedit angka, teks, atau elemen DOM di DevTools lalu mengambil screenshot-nya.
  2. Mengarang nomor tiket abuse (`ref_id`) atau mengklaim status "sudah diblokir" padahal domain masih aktif.
  3. Mendaftarkan 1 orang ke lebih dari 1 tim, atau membocorkan `NETRA_API_KEY` ke grup maupun repositori publik.
  4. Tidak memakai AI Netra (`deepseek/deepseek-v4.1-flash:uncensored`).
  5. Mengklaim berulang kali item tanpa halaman bukti yang sesuai, atau tidak membalas pesan audit panitia dalam 2x24 jam (6-14 Des).
- Pelanggaran yang berujung `[KOREKSI]` (potong poin): menempel hasil Google Search sebagai isi situs; memakai screenshot yang sama untuk 2 domain berbeda; melapor domain mati, parkir, atau situs berita non-judol; menyembunyikan bukti lama saat revisi.
- Data rekening publik deposit (`PAY_BANK` / `PAY_QRIS`) boleh ditampilkan utuh karena memang terpampang publik di halaman situs; sebaliknya jangan cantumkan NIK atau nomor HP korban pribadi.

---

## 8. Template Laporan Abuse Siap Copy-Paste (`mbr4`)

### A. Email ke Registrar / Hosting Luar Negeri (Bahasa Inggris)
Subjek: `Abuse Report: Illegal Online Gambling Network & Phishing Infrastructure (<seed_domain>)`

```text
Hello Abuse Team,

We are reporting an active illegal online gambling portal targeting users in Indonesia, hosted/registered through your service:

- Primary Domain: https://<seed_domain>
- Observed At: <found_at>
- Public IP / Origin: <ip_dan_asn>
- Archive Evidence: <urlscan_permalink>

Technical Indicators Observed (Read-Only):
1. The domain actively promotes unlicensed real-money gambling ("slot", "togel") accepting local Indonesian payment channels (QRIS / local bank transfer / e-wallets).
2. Related mirror/cluster domains sharing identical favicon/tracker/TLS SAN infrastructure:
   - <mirror_1>
   - <mirror_2>

Screenshots and raw HTTP verification headers are archived on our end and available upon request. Please review and take appropriate action in accordance with your Terms of Service and local jurisdiction compliance.

Could you also provide a reference ticket number for tracking?

Thank you,
<Nama Tim / Email Kontak>
```

### B. Aduan Konten Komdigi / Hosting Lokal (Bahasa Indonesia)
```text
Kepada Tim Aduan Konten / Abuse Desk,

Kami melaporkan situs aktif berkonten perjudian online ilegal yang menargetkan masyarakat Indonesia:

- URL / Domain Utama: https://<seed_domain>
- Waktu Ditemukan Aktif: <found_at>
- Kategori Pelanggaran: Perjudian Daring / Slot & Togel Ilegal
- Domain Cermin (Mirror) Terkait: <mirror_1>, <mirror_2>
- Bukti Pendukung: Halaman utama mempromosikan deposit uang rupiah melalui <bank/ewallet/qris> (permalink arsip: <urlscan_permalink>).

Mohon tindak lanjut pemblokiran/penangguhan layanan serta nomor tiket/aduan konfirmasi bila tersedia.

Hormat kami,
<Nama Tim / Email Kontak>
```

---

## 9. Checklist 10 Detik Sebelum `mbr1` Klik Submit

- [ ] `seed_domain` huruf kecil, tanpa `www.`, tanpa path, tanpa port (contoh: `contoh-slot123.xyz`).
- [ ] `found_at` berformat ISO-8601 `+07:00` dan tidak lebih tua dari 24 jam.
- [ ] Situs baru dicek masih aktif barusan.
- [ ] `ai_used` berisi `deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh` dan sudah dipakai nyata.
- [ ] Setiap `item_code` di `claims.json` benar-benar punya bukti pada nomor halaman `evidence_page` di PDF (buka PDF untuk memastikan).
- [ ] Klaster terbentuk dari >= 2 kelas sinyal independen, tidak ada pengulangan subdomain.
- [ ] Screenshot menampilkan bar URL dan jam sistem, tanpa edit DOM, tanpa NIK/HP korban.
- [ ] Ukuran `dossier.pdf` <= 25 MB dan teks di dalamnya bisa disalin (*text layer* aktif).
- [ ] Nomor tiket `ref_id` ditulis persis sama dengan bukti tiket asli.
- [ ] Selama 6-14 Desember 2026, `mbr1` wajib memantau email dan WhatsApp setiap hari untuk membalas panggilan audit panitia dalam maks 2x24 jam.
