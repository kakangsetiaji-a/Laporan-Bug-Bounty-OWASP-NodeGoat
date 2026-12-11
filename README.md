# Laporan Bug Bounty — OWASP NodeGoat

**Target Aplikasi:** OWASP NodeGoat (`http://localhost:4000`)  
**Name:** Dyral setiawan
**Email:** setiawan.dyral@widyatama.ac.id  
**Tanggal Pengujian:** 11 Desember 2026
**Target:** OWASP NodeGoat  

---

## 1. Ringkasan Eksekutif

Pengujian penetrasi (*grey-box penetration testing*) telah dilakukan terhadap aplikasi **OWASP NodeGoat** (*RetireEasy Employee Retirement Savings Management*) untuk mengidentifikasi celah keamanan berdasarkan standar **OWASP Top 10 (2021)**.

Dari hasil pengujian, ditemukan **7 kerentanan keamanan** dengan tingkat keparahan mulai dari **Critical** hingga **Medium**:

| ID | Nama Kerentanan | Kategori OWASP Top 10 | CWE | Tingkat Risiko |
|
| **VULN-01** | NoSQL Injection Authentication Bypass | A03:2021 – Injection | CWE-943 | **Critical** |
| **VULN-02** | Stored Cross-Site Scripting (XSS) | A03:2021 – Injection | CWE-79 | **High** |
| **VULN-03** | Insecure Direct Object Reference (IDOR) | A01:2021 – Broken Access Control | CWE-639 | **High** |
| **VULN-04** | Unvalidated URL Injection / Open Redirect | A01:2021 – Broken Access Control | CWE-601 | **Medium** |
| **VULN-05** | Weak Password Policy | A07:2021 – Identification & Auth Failures | CWE-521 | **Medium** |
| **VULN-06** | Missing HTTP Security Headers & Tech Disclosure | A05:2021 – Security Misconfiguration | CWE-693 | **Medium** |
| **VULN-07** | Insecure Session Cookie Configuration | A05:2021 – Security Misconfiguration | CWE-614 | **Medium** |

---

## 2. Rincian Temuan & Proof of Concept (PoC)

### VULN-01: NoSQL Injection Authentication Bypass
* **Kategori:** A03:2021 – Injection (CWE-943)
* **Endpoint:** `POST /login`
* **Deskripsi:** Endpoint autentikasi memproses body JSON secara langsung ke query MongoDB tanpa melakukan sanitasi tipe data. Penyerang dapat mengirimkan operator query NoSQL (`{"$ne": ""}`) untuk melewati proses verifikasi kredensial tanpa mengetahui username maupun password yang sah.
* **Langkah Reproduksi:**
  1. Kirim permintaan HTTP `POST` ke `http://localhost:4000/login` dengan header `Content-Type: application/json`.
  2. Gunakan payload `{"userName": {"$ne": ""}, "password": {"$ne": ""}}`.
  3. Server merespons dengan status `HTTP/1.1 200 OK` dan menerbitkan cookie sesi `connect.sid` yang sah.
* **Bukti (PoC):**
  ![NoSQL Injection Bypass](assets/poc-3-nosql-bypass.png)
* **Rekomendasi Perbaikan:** Validasi tipe data input (`typeof req.body.userName === 'string'`) sebelum diteruskan ke query MongoDB atau gunakan pustaka sanitasi seperti `express-mongo-sanitize`.

---

### VULN-02: Stored Cross-Site Scripting (XSS)
* **Kategori:** A03:2021 – Injection (CWE-79)
* **Endpoint:** `POST /profile` (`firstName`)
* **Deskripsi:** Kolom input **First Name** pada halaman profil menyimpan payload HTML/JavaScript ke database tanpa sanitasi, dan merendernya kembali secara langsung tanpa output encoding. Skrip berbahaya tersebut tereksekusi otomatis setiap kali halaman profil atau alokasi pengguna dimuat.
* **Langkah Reproduksi:**
  1. Login ke aplikasi lalu buka menu **Profile** (`/profile`).
  2. Masukkan payload `<img src=x onerror=alert('XSS')>` pada kolom **First Name**, isi *Bank Routing #* dengan `0198212#`, lalu klik **Submit**.
  3. Browser langsung mengeksekusi kode JavaScript dan memunculkan dialog `XSS`.
* **Bukti (PoC):**
  ![Stored XSS](assets/poc-1-xss.png)
* **Rekomendasi Perbaikan:** Terapkan *context-aware output encoding* pada template engine serta tambahkan header `Content-Security-Policy` (CSP).

---

### VULN-03: Insecure Direct Object Reference (IDOR)
* **Kategori:** A01:2021 – Broken Access Control (CWE-639)
* **Endpoint:** `GET /allocations/:userId`
* **Deskripsi:** Endpoint `/allocations/:userId` tidak memverifikasi apakah ID pengguna pada parameter URL sesuai dengan sesi pengguna yang sedang login. Pengguna biasa dapat mengubah angka ID di URL untuk melihat rincian portofolio investasi milik pengguna lain secara tidak sah.
* **Langkah Reproduksi:**
  1. Login menggunakan akun pengguna biasa (`user1`).
  2. Akses menu **Allocations**, lalu ubah parameter ID pada URL menjadi `http://localhost:4000/allocations/2`.
  3. Sistem menampilkan data alokasi aset milik pengguna lain (*Domestic Stocks: 16%, Funds: 12%, Bonds: 72%*).
* **Bukti (PoC):**
  ![IDOR](assets/poc-2-idor.png)
* **Rekomendasi Perbaikan:** Ambil identitas pengguna secara eksklusif dari objek sesi server (`req.session.userId`), bukan dari parameter URL yang dapat dimodifikasi klien.

---

### VULN-04: Unvalidated URL Attribute Injection (Open Redirect) & Broken CSRF
* **Kategori:** A01:2021 – Broken Access Control (CWE-601 & CWE-352)
* **Endpoint:** `GET /profile`
* **Deskripsi:** Input pengguna pada kolom **First Name** disisipkan langsung ke atribut `href` tautan eksternal *"Google search this profile by name"* tanpa *URL encoding* maupun validasi domain tujuan. Selain itu, ditemukan `<input type="hidden" name="_csrf" value>` dengan nilai token kosong pada formulir profil.
* **Langkah Reproduksi:**
  1. Masukkan string manipulasi parameter URL `Dyralsetiawan&btnI=I'm+Feeling+Lucky&q=site:evil.com` pada kolom **First Name**.
  2. Lakukan *Inspect Element* pada tautan **Google search this profile by name**.
  3. Atribut `href` memuat input tidak tersanitasi secara langsung dan nilai token `_csrf` terlihat kosong.
* **Bukti (PoC):**
  ![Unvalidated URL Redirect](assets/poc-4-open-redirect.png)
* **Rekomendasi Perbaikan:** Lakukan encoding URL menggunakan `encodeURIComponent()`, tambahkan `rel="noopener noreferrer"`, serta pastikan middleware CSRF aktif menghasilkan token acak yang valid.

---

### VULN-05: Weak Password Policy
* **Kategori:** A07:2021 – Identification and Authentication Failures (CWE-521)
* **Endpoint:** `POST /signup`
* **Deskripsi:** Formulir pendaftaran akun baru tidak menerapkan kebijakan panjang minimal maupun kompleksitas kata sandi. Pengguna dapat mendaftarkan akun menggunakan kata sandi yang hanya terdiri dari 1 karakter.
* **Langkah Reproduksi:**
  1. Buka halaman pendaftaran `http://localhost:4000/signup`.
  2. Isi formulir pendaftaran dengan username `kakang` dan password sepanjang 1 karakter (`1`), lalu klik **Submit**.
  3. Sistem menerima pendaftaran tersebut tanpa menolak kata sandi yang terlalu lemah.
* **Bukti (PoC):**
  ![Weak Password Policy](assets/poc-5-weak-password.png)
* **Rekomendasi Perbaikan:** Terapkan validasi kata sandi minimal 8–12 karakter dengan kombinasi huruf besar, huruf kecil, angka, dan simbol sesuai standar NIST SP 800-63B.

---

### VULN-06: Missing HTTP Security Headers & Technology Disclosure
* **Kategori:** A05:2021 – Security Misconfiguration (CWE-693 & CWE-200)
* **Endpoint:** Seluruh respons HTTP (`GET /login`)
* **Deskripsi:** Server membocorkan teknologi *backend* melalui header `X-Powered-By: Express` dan tidak menyertakan header keamanan dasar seperti `X-Frame-Options`, `X-Content-Type-Options`, maupun `Content-Security-Policy`, sehingga rentan terhadap serangan **Clickjacking** dan *fingerprinting*.
* **Langkah Reproduksi:**
  1. Jalankan perintah `curl -I http://localhost:4000/login` pada terminal.
  2. Periksa header respons HTTP yang dikembalikan oleh server.
* **Bukti (PoC):**
  ![Missing Security Headers](assets/poc-6-misconfig-headers.png)
* **Rekomendasi Perbaikan:** Pasang middleware `helmet` (`app.use(helmet())`) pada Express.js untuk menyembunyikan header `X-Powered-By` dan mengaktifkan header keamanan standar.

---

### VULN-07: Insecure Session Cookie Configuration
* **Kategori:** A05:2021 – Security Misconfiguration (CWE-614 & CWE-1275)
* **Endpoint:** `Set-Cookie` (`connect.sid`)
* **Deskripsi:** Cookie sesi autentikasi (`connect.sid`) diterbitkan tanpa atribut `Secure` (`Secure: false`) dan tanpa atribut `SameSite` (`SameSite: ""`), sehingga meningkatkan risiko pembajakan sesi (*Session Hijacking*) pada jaringan non-HTTPS serta penyalahgunaan sesi lintas situs (*CSRF*).
* **Langkah Reproduksi:**
  1. Periksa header respons `Set-Cookie` melalui `curl -I http://localhost:4000/login | grep -i "set-cookie"` atau tab **Storage -> Cookies** di *Developer Tools*.
  2. Terlihat cookie `connect.sid` hanya memiliki flag `HttpOnly` tanpa flag `Secure` maupun `SameSite`.
* **Bukti (PoC):**
  ![Insecure Session Cookie](assets/poc-7-insecure-cookie.png)
* **Rekomendasi Perbaikan:** Konfigurasikan opsi cookie pada `express-session` dengan menyertakan `secure: true` (pada lingkungan HTTPS) dan `sameSite: 'strict'`.
