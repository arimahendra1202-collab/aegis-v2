---
name: passive-web-audit
description: Menjalankan audit keamanan web pasif & non-destruktif (HTTP security headers, cookie hygiene, dan TLS certificate) terhadap target yang telah diotorisasi melalui Scope Guardian.
compatibility: Memerlukan Python 3.11+, httpx, dan AuthorizationContract yang valid.
metadata:
  author: aegis-v2-core
  version: "1.0.0"
  permissions:
    - audit_passive_web
    - audit_tls
  standards:
    - OWASP ASVS 5.0
    - OWASP WSTG 4.2
---

# Prosedur Audit Web Pasif (AEGIS V2)

1. **Verifikasi Otorisasi Wajib:** Kirim `AuthorizationContract`, target URL, metode `passive_http`, dan `cap.audit.passive_http_headers` ke `ScopeGuardian`. Hentikan segera jika ditolak.
2. **Inspeksi HTTP Pasif:** Lakukan satu permintaan `GET` non-destruktif tanpa payload eksploitasi. Evaluasi:
   - `Strict-Transport-Security` (HSTS)
   - `Content-Security-Policy` (CSP)
   - `X-Content-Type-Options`
   - `X-Frame-Options` / `frame-ancestors`
   - `Referrer-Policy` & `Permissions-Policy`
   - Header informasi versi server (`Server`, `X-Powered-By`)
   - Atribut `Set-Cookie` (`Secure`, `HttpOnly`, `SameSite`)
3. **Inspeksi TLS Pasif (khusus HTTPS):** Periksa versi protokol TLS ternegosiasi, masa berlaku sertifikat, dan kesesuaian hostname melalui stdlib `ssl`.
4. **Sanitasi Bukti:** Redaksi seluruh nilai token/cookie melalui `UntrustedDataSanitizer` sebelum disimpan atau dilaporkan.
5. **Klasifikasi & Pelaporan:** Pisahkan temuan `CONFIRMED` dari `INDICATION`, petakan ke CWE & OWASP ASVS 5.0, serta sertakan limitasi pengujian pasif.
