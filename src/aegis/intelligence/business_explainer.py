"""AEGIS V5 Business Owner Explanation Engine.

Translates every technical finding into plain Indonesian with everyday analogies, clear cause-and-effect,
business impact, urgency level, developer action summary, and a jargon-free glossary.
"""

from __future__ import annotations

from aegis.models import AegisFinding, BusinessExplanation, Severity

BUSINESS_GLOSSARY: dict[str, str] = {
    "SPF": "Daftar resmi alamat server yang diizinkan mengirim email memakai nama domain bisnis Anda (seperti daftar kurir resmi perusahaan).",
    "DMARC": "Aturan keamanan untuk memberi tahu Gmail/Outlook apa yang harus dilakukan bila ada email palsu mencatut nama domain Anda (biarkan, masukkan spam, atau tolak).",
    "DKIM": "Tanda tangan digital tak terlihat pada email resmi perusahaan agar penerima yakin isi email tidak dipalsukan.",
    "CSP": "Content Security Policy — daftar aturan di browser pengunjung yang membatasi skrip apa saja yang boleh berjalan di halaman website Anda.",
    "XSS": "Cross-Site Scripting — kondisi ketika skrip asing berhasil disisipkan dan berjalan di browser pengunjung website Anda.",
    "Clickjacking": "Trik menempelkan halaman website Anda secara transparan di atas situs lain agar pengunjung tanpa sadar menekan tombol di website Anda.",
    "HSTS": "Aturan agar browser pengunjung selalu membuka website lewat jalur terenkripsi HTTPS, bukan HTTP polos.",
    "TLS / HTTPS": "Gembok enkripsi yang mengacak data antara HP/laptop pengunjung dan server website agar tidak bisa diintip di Wi-Fi publik.",
    "CAA": "Daftar lembaga penerbit sertifikat gembok HTTPS resmi yang diizinkan menerbitkan sertifikat untuk domain Anda.",
    "Authentication": "Proses membuktikan identitas pengguna (misalnya login dengan email & password).",
    "Authorization": "Aturan hak akses setelah login — menentukan siapa boleh melihat atau mengubah data apa.",
}


def _urgency_for_severity(sev: Severity) -> str:
    return {
        Severity.CRITICAL: "SANGAT MENDESAK (Target perbaikan 24–72 jam)",
        Severity.HIGH: "MENDESAK (Target perbaikan 3–7 hari)",
        Severity.MEDIUM: "PENTING (Target perbaikan 1–2 minggu)",
        Severity.LOW: "DISARANKAN (Target perbaikan 2–4 minggu)",
        Severity.INFO: "PENINGKATAN BEST PRACTICE (Jadwalkan saat maintenance rutin)",
    }[sev]


class BusinessOwnerExplanationEngine:
    """Produces non-technical Indonesian explanations and analogies for business owners."""

    def enrich(self, findings: list[AegisFinding]) -> list[AegisFinding]:
        return [f.model_copy(update={"business_explanation": self._explain(f)}) for f in findings]

    def _explain(self, f: AegisFinding) -> BusinessExplanation:
        fid = f.finding_id
        urg = _urgency_for_severity(f.severity)

        if fid == "WEB-CONFIG-HEADER-DRIFT":
            return BusinessExplanation(
                plain_summary="Pengaturan pengaman browser tidak konsisten antar-halaman: halaman depan sudah dikunci, tetapi sebagian halaman dalam (seperti halaman login, pembayaran, atau halaman lama) kehilangan pengaman tersebut.",
                everyday_analogy="Seperti pintu depan kantor yang sudah dipasangi kunci ganda dan satpam, tetapi pintu samping menuju ruang kasir dibiarkan tanpa kunci.",
                why_dangerous="Penyerang tidak perlu menembus halaman depan yang kuat—mereka cukup mengincar halaman dalam yang lupa dipasangi pelindung.",
                what_could_happen="Pengunjung tetap rentan terhadap manipulasi tampilan (clickjacking) atau skrip berbahaya saat membuka halaman penting seperti login/pembayaran.",
                developer_action="Developer memindahkan aturan security header ke pengaturan global server/CDN sehingga berlaku otomatis ke SEMUA halaman, bukan hanya halaman depan.",
                urgency_label=urg,
                how_to_know_fixed="Saat dicek ulang multi-halaman oleh AEGIS, seluruh halaman yang diperiksa memiliki pelindung yang seragam tanpa inkonsistensi.",
                glossary_terms={"CSP": BUSINESS_GLOSSARY["CSP"], "Clickjacking": BUSINESS_GLOSSARY["Clickjacking"]},
            )

        if fid.startswith("WEB-JS-EXPOSED-SECRET-"):
            return BusinessExplanation(
                plain_summary="Ditemukan kunci rahasia/API key yang ikut terbawa masuk ke berkas JavaScript publik yang bisa dibuka siapa saja lewat browser.",
                everyday_analogy="Seperti menempelkan kunci brankas atau PIN rekening kantor di papan pengumuman depan toko — siapa pun yang lewat tinggal mencatatnya.",
                why_dangerous="Siapa saja yang menekan Inspect Element / DevTools di browser dapat menyalin kunci tersebut dan mencoba mengakses layanan berbayar atau data bisnis Anda.",
                what_could_happen="Penyalahgunaan tagihan cloud/pembayaran, akses tidak sah ke layanan pihak ketiga, atau kebocoran data.",
                developer_action="Segera cabut dan ganti (rotate) kunci yang bocor, pindahkan pemanggilan layanan rahasia ke sisi server backend (jangan pernah ditaruh di kode frontend), lalu deploy ulang.",
                urgency_label=urg,
                how_to_know_fixed="Kunci lama sudah dinonaktifkan dan pemeriksaan ulang pada berkas JS publik AEGIS tidak lagi menemukan pola kunci rahasia.",
                glossary_terms={},
            )

        if fid == "WEB-JS-SOURCEMAP-EXPOSED":
            return BusinessExplanation(
                plain_summary="Cetak biru kode frontend asli (berkas `.js.map`) ikut terpasang dan bisa diunduh bebas oleh siapa saja dari website produksi.",
                everyday_analogy="Seperti sudah membangun gedung toko yang rapi, tetapi lupa meninggalkan denah instalasi kabel dan ruang kontrol lengkap di meja resepsionis.",
                why_dangerous="Mempermudah pihak tak bertanggung jawab membaca struktur kode tampilan asli dan daftar alamat API internal Anda jauh lebih cepat.",
                what_could_happen="Pemetaan celah keamanan oleh pihak luar menjadi jauh lebih mudah serta kode frontend asli dapat disalin.",
                developer_action="Matikan publikasi berkas source map pada pengaturan build produksi (mis. `productionBrowserSourceMaps: false`) lalu deploy ulang.",
                urgency_label=urg,
                how_to_know_fixed="Mengakses alamat `.js.map` mengembalikan 404 (tidak ditemukan) saat dicek ulang oleh AEGIS.",
                glossary_terms={},
            )

        if fid == "WEB-ERROR-STACKTRACE-LEAK":
            return BusinessExplanation(
                plain_summary="Saat pengunjung membuka halaman yang salah/error, website menampilkan pesan teknis internal server (stack trace) secara terbuka.",
                everyday_analogy="Seperti mesin kasir yang saat rusak malah menampilkan kode program dan alamat gudang internal di layar menghadap pembeli, bukan sekadar tulisan 'Maaf, halaman tidak ditemukan'.",
                why_dangerous="Pesan error teknis membocorkan jenis framework, struktur direktori, atau bentuk kueri database yang sangat dicari pelaku serangan.",
                what_could_happen="Pelaku serangan mendapat petunjuk akurat untuk menyusun serangan lanjutan yang menargetkan sistem Anda.",
                developer_action="Matikan mode debug (`APP_DEBUG=false` / `DEBUG=False`) di server produksi dan tampilkan halaman error ramah pengguna saja.",
                urgency_label=urg,
                how_to_know_fixed="Saat alamat halaman acak dibuka, website hanya menampilkan halaman 404 bersih tanpa pesan teknis internal.",
                glossary_terms={},
            )

        if fid.startswith("DNS-SUBDOMAIN-TAKEOVER-RISK-"):
            return BusinessExplanation(
                plain_summary="Salah satu subdomain resmi Anda masih menunjuk ke layanan cloud lama yang sudah kosong/tidak aktif (dangling CNAME).",
                everyday_analogy="Seperti papan petunjuk cabang toko Anda masih menunjuk ke ruko yang sewanya sudah habis — orang asing bisa menyewa ruko kosong itu dan memasang papan nama bisnis Anda untuk menipu pelanggan.",
                why_dangerous="Jika pihak lain mendaftarkan ulang nama layanan kosong itu di penyedia cloud, mereka bisa menguasai subdomain resmi milik bisnis Anda.",
                what_could_happen="Halaman phishing resmi di bawah nama domain bisnis Anda serta potensi pencurian sesi cookie pelanggan.",
                developer_action="Hapus record DNS CNAME subdomain yang sudah tidak terpakai tersebut di panel DNS domain Anda.",
                urgency_label=urg,
                how_to_know_fixed="Pengecekan ulang DNS memastikan record CNAME kosong sudah dihapus atau menunjuk ke layanan aktif milik Anda.",
                glossary_terms={},
            )

        if fid == "DNS-SPF-MULTIPLE-PERMERROR":
            return BusinessExplanation(
                plain_summary="Pengaturan daftar pengirim email resmi (SPF) untuk domain Anda tertulis dua kali secara terpisah sehingga saling bentrok.",
                everyday_analogy="Seperti kantor Anda menyerahkan dua surat kuasa kurir resmi yang berbeda ke satpam gedung — karena ada dua versi yang bentrok, satpam menjadi bingung dan menganggap keduanya tidak sah.",
                why_dangerous="Gmail atau Outlook penerima bisa menolak/memasukkan email resmi dari bisnis Anda ke folder Spam, sekaligus melemahkan perlindungan terhadap penipu yang mengaku sebagai bisnis Anda.",
                what_could_happen="Pelanggan tidak menerima email verifikasi/transaksi penting, dan penipu lebih leluasa mengirim email palsu mengatasnamakan perusahaan Anda.",
                developer_action="Admin DNS (di panel domain) menggabungkan kedua baris aturan SPF tersebut menjadi SATU baris tunggal sesuai layanan email yang benar-benar dipakai.",
                urgency_label=urg,
                how_to_know_fixed="Pengecekan ulang DNS menunjukkan hanya ada tepat 1 baris aturan `v=spf1` yang valid dan email uji masuk normal ke kotak masuk (bukan Spam).",
                glossary_terms={"SPF": BUSINESS_GLOSSARY["SPF"], "DMARC": BUSINESS_GLOSSARY["DMARC"]},
            )

        if fid.startswith("DNS-DMARC-"):
            is_missing = "missing" in f.sanitized_evidence.lower() or "tidak ditemukan" in f.title.lower()
            return BusinessExplanation(
                plain_summary=(
                    "Domain Anda belum memiliki aturan pengaman email (DMARC) sama sekali untuk memberi tahu penerima cara menangani email palsu."
                    if is_missing
                    else "Aturan pengaman email domain (DMARC) saat ini baru berada di mode 'hanya melihat' (belum menolak email palsu)."
                ),
                everyday_analogy=(
                    "Seperti toko tanpa aturan pemeriksaan identitas sama sekali di pintu masuk — siapa pun bisa mengaku sebagai kurir resmi perusahaan."
                    if is_missing
                    else "Seperti memasang CCTV di pintu toko yang hanya merekam orang mencurigakan, tetapi pintu belum dikunci dan satpam belum diperintahkan menahan penyusup."
                ),
                why_dangerous="Jika ada penipu mengirim email tagihan palsu memakai nama domain Anda, sistem email pelanggan belum diberi instruksi untuk memblokirnya.",
                what_could_happen="Pelanggan atau mitra bisa tertipu email phishing yang terlihat sangat mirip dengan email resmi perusahaan Anda.",
                developer_action="Bila domain tidak dipakai mengirim email, pasang `v=spf1 -all` dan DMARC `p=reject`; bila dipakai mengirim email, rapikan SPF + DKIM lalu naikkan DMARC ke `p=quarantine` dan `p=reject`.",
                urgency_label=urg,
                how_to_know_fixed="Pengecekan ulang DNS pada `_dmarc` menampilkan status `p=quarantine` atau `p=reject`.",
                glossary_terms={"DMARC": BUSINESS_GLOSSARY["DMARC"], "DKIM": BUSINESS_GLOSSARY["DKIM"]},
            )

        if fid in {"WEB-HDR-CSP-MISSING", "WEB-CSP-WEAK-DIRECTIVES"}:
            return BusinessExplanation(
                plain_summary="Website belum memasang aturan pengaman di browser pengunjung (CSP) untuk membatasi kode/skrip apa saja yang boleh berjalan.",
                everyday_analogy="Seperti mengadakan acara kantor tanpa daftar tamu resmi di pintu masuk — jika ada orang asing menyusup membawa alat aneh, resepsionis tidak punya daftar untuk menahannya.",
                why_dangerous="Jika suatu hari ada celah di website atau layanan pihak ketiga yang disusupi, tidak ada pagar pelindung tambahan di browser untuk menghentikan skrip berbahaya.",
                what_could_happen="Tampilan website di HP/laptop pengunjung bisa dimanipulasi, muncul pop-up penipuan, atau data yang sedang diketik pengunjung berisiko diintip.",
                developer_action="Developer menambahkan aturan header `Content-Security-Policy` di konfigurasi hosting (diuji dulu dengan mode `Report-Only` agar tampilan tidak rusak, lalu diaktifkan penuh).",
                urgency_label=urg,
                how_to_know_fixed="Saat dicek ulang oleh AEGIS, header `Content-Security-Policy` aktif penuh dan halaman website tetap tampil normal tanpa error.",
                glossary_terms={"CSP": BUSINESS_GLOSSARY["CSP"], "XSS": BUSINESS_GLOSSARY["XSS"]},
            )

        if fid == "WEB-HDR-CLICKJACKING":
            return BusinessExplanation(
                plain_summary="Website belum melarang situs asing menempelkan halaman website Anda di dalam bingkai (iframe) tersembunyi.",
                everyday_analogy="Seperti mesin ATM tanpa penutup layar — penipu bisa menempelkan lapisan kaca transparan palsu di atas tombol asli sehingga orang mengira menekan tombol lain.",
                why_dangerous="Situs penipu bisa menyembunyikan halaman website Anda di balik tombol umpan (mis. 'Klaim Hadiah') untuk memancing klik tak disengaja dari pengunjung.",
                what_could_happen="Pengunjung bisa tanpa sadar mengirim formulir atau menekan tombol sensitif di website Anda.",
                developer_action="Developer menambahkan satu baris pengaturan pelindung anti-bingkai (`X-Frame-Options: DENY` dan `frame-ancestors 'none'`) pada konfigurasi hosting.",
                urgency_label=urg,
                how_to_know_fixed="Pengecekan ulang AEGIS memastikan header pelindung anti-clickjacking aktif dan website tidak dapat dibuka di dalam bingkai situs asing.",
                glossary_terms={"Clickjacking": BUSINESS_GLOSSARY["Clickjacking"]},
            )

        if fid == "WEB-HDR-XCTO-MISSING":
            return BusinessExplanation(
                plain_summary="Website belum mengunci cara browser membaca jenis berkas (gambar, teks, skrip) agar tidak salah menebak.",
                everyday_analogy="Seperti paket kiriman tanpa label 'Dokumen / Pecah Belah' yang jelas sehingga petugas kurir menebak-nebak isinya sendiri.",
                why_dangerous="Pada kondisi tertentu, browser bisa keliru menganggap berkas biasa sebagai program skrip yang boleh dijalankan.",
                what_could_happen="Meningkatkan risiko eksekusi konten tak diinginkan di browser pengunjung tertentu.",
                developer_action="Developer menambahkan satu baris header standar `X-Content-Type-Options: nosniff` di konfigurasi hosting (perubahan sangat aman dan cepat).",
                urgency_label=urg,
                how_to_know_fixed="Pengecekan ulang AEGIS menampilkan `X-Content-Type-Options: nosniff` aktif.",
                glossary_terms={},
            )

        if fid == "WEB-HDR-REFERRER-MISSING":
            return BusinessExplanation(
                plain_summary="Website belum mengatur seberapa banyak alamat halaman yang boleh dibagikan ke situs lain saat pengunjung mengklik tautan keluar.",
                everyday_analogy="Seperti amplop surat yang menuliskan alamat lengkap hingga nomor ruangan pribadi di bagian luar amplop, padahal cukup nama gedungnya saja.",
                why_dangerous="Jika ada alamat halaman internal atau kode tertentu di URL, informasi tersebut bisa ikut terbaca oleh situs pihak ketiga yang diklik pengunjung.",
                what_could_happen="Kebocoran ringan informasi alamat halaman internal ke analitik atau situs eksternal.",
                developer_action="Developer menambahkan header `Referrer-Policy: strict-origin-when-cross-origin` di konfigurasi hosting.",
                urgency_label=urg,
                how_to_know_fixed="Pengecekan ulang AEGIS memastikan header `Referrer-Policy` sudah terpasang.",
                glossary_terms={},
            )

        if fid == "WEB-HYGIENE-SECURITY-TXT-MISSING":
            return BusinessExplanation(
                plain_summary="Website belum menyediakan berkas kontak keamanan resmi (`security.txt`) bagi peneliti keamanan yang ingin melapor celah secara baik-baik.",
                everyday_analogy="Seperti gedung perusahaan yang tidak mencantumkan nomor telepon darurat/satpam di papan depan, sehingga orang baik yang melihat pintu terbuka bingung melapor ke mana.",
                why_dangerous="Bukan celah teknis langsung, namun membuat laporan keamanan dari pihak luar berisiko terlambat sampai ke tim Anda.",
                what_could_happen="Jika ada peneliti independen menemukan masalah, mereka kesulitan menghubungi tim teknis Anda secara cepat.",
                developer_action="Developer menambahkan berkas teks kecil `/.well-known/security.txt` berisi email keamanan resmi perusahaan.",
                urgency_label=urg,
                how_to_know_fixed="Membuka `/.well-known/security.txt` di browser menampilkan kontak keamanan resmi perusahaan.",
                glossary_terms={},
            )

        if fid == "DNS-CAA-MISSING":
            return BusinessExplanation(
                plain_summary="Domain belum mencantumkan daftar resmi lembaga penerbit sertifikat gembok HTTPS (CAA).",
                everyday_analogy="Seperti kantor yang belum memberi daftar toko kunci resmi yang boleh menggandakan kunci kantor.",
                why_dangerous="Bukan celah mendesak, namun menambahkan daftar CAA memberi lapisan pengaman ekstra agar lembaga tak dikenal tidak mudah menerbitkan sertifikat untuk domain Anda.",
                what_could_happen="Mengurangi lapisan pengaman tambahan pada pengelolaan sertifikat HTTPS domain.",
                developer_action="Admin DNS menambahkan catatan CAA untuk penerbit sertifikat resmi yang dipakai penyedia hosting.",
                urgency_label=urg,
                how_to_know_fixed="Pengecekan ulang DNS menampilkan catatan CAA yang cocok dengan penyedia hosting.",
                glossary_terms={"CAA": BUSINESS_GLOSSARY["CAA"], "TLS / HTTPS": BUSINESS_GLOSSARY["TLS / HTTPS"]},
            )

        return BusinessExplanation(
            plain_summary=f"Ditemukan kelemahan keamanan: {f.title}.",
            everyday_analogy="Seperti salah satu kunci pengaman di area penting bangunan yang belum terpasang sempurna sehingga memperbesar risiko jika ada pihak yang mencoba menyalahgunakannya.",
            why_dangerous=f.user_impact,
            what_could_happen=f.business_impact,
            developer_action=f.remediation,
            urgency_label=urg,
            how_to_know_fixed=f.retest_plan,
            glossary_terms={},
        )
