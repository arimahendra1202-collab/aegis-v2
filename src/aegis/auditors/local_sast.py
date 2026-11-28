"""Deterministic Offline SAST & Secret Hygiene Auditor (Python AST + Defensive Patterns)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from aegis.governance.sanitizer import UntrustedDataSanitizer
from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.models import AegisFinding, AuthorizationContract, FindingStatus, Severity

CAPABILITY_ID = "cap.audit.local_sast_secrets"
EXCLUDED_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache"})
TEXT_EXTENSIONS = frozenset(
    {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".yaml", ".yml", ".toml", ".env", ".ini", ".cfg"}
)
JS_TS_EXTENSIONS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
SQL_KEYWORD_RE = re.compile(r"(?i)\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b")
AUTH_GUARD_RE = re.compile(
    r"(?i)\b(?:depends|login_required|jwt_required|auth_required|require_auth|verify_token|"
    r"current_user|get_current_user|authorize|permission|rbac|scope_guardian|check_auth|is_authenticated)\b"
)
JS_DANGEROUS_PATTERNS: list[tuple[str, str, re.Pattern[str], Severity, str, float, str]] = [
    (
        "DOM-XSS",
        "Potensi DOM XSS pada Frontend JS/TS (dangerouslySetInnerHTML / innerHTML)",
        re.compile(r"(?:dangerouslySetInnerHTML\s*=|\.\s*innerHTML\s*=)"),
        Severity.MEDIUM,
        "CWE-79",
        6.1,
        "Hindari `dangerouslySetInnerHTML`/`innerHTML` dengan data tak tepercaya; gunakan rendering teks aman atau sanitasi ketat DOMPurify.",
    ),
    (
        "CHILD-EXEC",
        "Eksekusi Shell Dinamis Node.js (child_process.exec / execSync)",
        re.compile(r"\b(?:child_process\.exec|execSync|exec)\s*\([^)]*(?:\$\{|\+)"),
        Severity.HIGH,
        "CWE-78",
        7.8,
        "Ganti `exec`/`execSync` berbasis string interpolasi dengan `execFile`/`spawn` berargumen array eksplisit (`shell: false`).",
    ),
    (
        "DYNAMIC-EVAL",
        "Penggunaan Eksekusi Kode Dinamis JS/TS (eval / new Function)",
        re.compile(r"(?:\beval\s*\(|new\s+Function\s*\()"),
        Severity.HIGH,
        "CWE-95",
        8.1,
        "Hilangkan `eval()`/`new Function()` dan gunakan `JSON.parse()` atau parser eksplisit.",
    ),
    (
        "ROUTE-NO-AUTHZ",
        "Indikasi Route Mutasi Express/Node Berparameter ID Tanpa Middleware Autentikasi (Potensi BOLA/IDOR)",
        re.compile(r"""\b(?:app|router)\.(?:delete|put|patch)\s*\(\s*['"`][^'"`]*:[a-zA-Z_][a-zA-Z0-9_]*[^'"`]*['"`]\s*,\s*(?:async\s*)?\(\s*req\b"""),
        Severity.MEDIUM,
        "CWE-639",
        6.5,
        "Pasang middleware autentikasi + verifikasi kepemilikan objek (BOLA/IDOR) sebelum handler pada setiap endpoint mutasi berparameter ID.",
    ),
]

SECRET_DETECTION_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("AWS_ACCESS_KEY", "Hardcoded AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_PAT", "Hardcoded GitHub Personal Access Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b")),
    ("PRIVATE_KEY_HEADER", "Private Key Material Hardcoded di Source Code", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("HARDCODED_SECRET_ASSIGN", "Potensi Secret/Password Hardcoded pada Variabel", re.compile(r"""(?i)\b(?:api_key|secret_key|db_password|client_secret|jwt_secret)\s*=\s*['"][A-Za-z0-9_\-!@#$%^&*]{10,}['"]""")),
]


class LocalSastAuditor:
    """Runs offline static security analysis & secret hygiene checks within authorized local roots."""

    def __init__(self, guardian: AuthorizationScopeGuardian) -> None:
        self.guardian = guardian
        self.sanitizer = UntrustedDataSanitizer()

    def scan_directory(self, target_dir: Path, contract: AuthorizationContract) -> dict[str, object]:
        resolved = target_dir.resolve()
        decision = self.guardian.authorize(
            contract=contract,
            target=str(resolved),
            method="sast",
            capability_id=CAPABILITY_ID,
            is_local_path=True,
        )
        findings: list[AegisFinding] = []
        files_scanned = 0

        for path in resolved.rglob("*"):
            if any(part in EXCLUDED_DIRS for part in path.parts):
                continue
            if not path.is_file() or path.suffix.lower() not in TEXT_EXTENSIONS:
                continue
            if path.stat().st_size > 1_000_000:
                continue
            files_scanned += 1
            rel = str(path.relative_to(resolved))
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            findings.extend(self._scan_secrets(rel, content))
            if path.suffix.lower() == ".py":
                findings.extend(self._scan_python_ast(rel, content))
            elif path.suffix.lower() in JS_TS_EXTENSIONS:
                findings.extend(self._scan_js_ts_patterns(rel, content))

        return {
            "source_path": str(resolved),
            "audit_entry_hash": decision.audit_entry_hash,
            "files_scanned": files_scanned,
            "findings": findings,
        }

    def _scan_secrets(self, rel_path: str, content: str) -> list[AegisFinding]:
        found: list[AegisFinding] = []
        for lineno, line in enumerate(content.splitlines(), start=1):
            for rule_id, title, pattern in SECRET_DETECTION_RULES:
                if pattern.search(line):
                    redacted = self.sanitizer.sanitize(line.strip()).sanitized_text
                    found.append(
                        AegisFinding(
                            finding_id=f"SAST-SEC-{rule_id}-{rel_path}:{lineno}",
                            title=title,
                            affected_component=f"{rel_path}:{lineno}",
                            sanitized_evidence=f"Baris {lineno} (teredaksi): {redacted}",
                            validation_status=FindingStatus.CONFIRMED
                            if rule_id != "HARDCODED_SECRET_ASSIGN"
                            else FindingStatus.INDICATION,
                            confidence=0.95 if rule_id != "HARDCODED_SECRET_ASSIGN" else 0.80,
                            severity=Severity.HIGH,
                            cwe_id="CWE-798",
                            cvss_score=7.5,
                            asvs_ref="OWASP ASVS 5.0 V13.3.1",
                            root_cause="Kredensial atau secret tertanam langsung di dalam berkas kode/konfigurasi.",
                            business_impact="Paparan kredensial dapat memberikan akses tidak sah ke infrastruktur atau layanan pihak ketiga.",
                            remediation="Segera rotasi kredensial yang terpapar, pindahkan ke Secret Manager / environment variable, dan aktifkan pre-commit secret scanning (Gitleaks).",
                            retest_plan="Jalankan ulang pemindaian secret dan pastikan tidak ada secret literal yang tersisa di working tree maupun riwayat Git.",
                            source_capability=CAPABILITY_ID,
                        )
                    )
        return found

    def _scan_python_ast(self, rel_path: str, content: str) -> list[AegisFinding]:
        try:
            tree = ast.parse(content, filename=rel_path)
        except SyntaxError:
            return []

        findings: list[AegisFinding] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            lineno = getattr(node, "lineno", 0)
            func_name = self._extract_call_name(node.func)

            # 1. Dangerous dynamic execution: eval() / exec()
            if func_name in {"eval", "exec"}:
                findings.append(
                    AegisFinding(
                        finding_id=f"SAST-PY-DYNAMIC-EXEC-{rel_path}:{lineno}",
                        title=f"Penggunaan Fungsi Eksekusi Dinamis Berisiko ({func_name})",
                        affected_component=f"{rel_path}:{lineno}",
                        sanitized_evidence=f"AST Call '{func_name}()' terdeteksi pada baris {lineno}.",
                        validation_status=FindingStatus.INDICATION,
                        confidence=0.85,
                        severity=Severity.HIGH,
                        cwe_id="CWE-95",
                        cvss_score=8.1,
                        asvs_ref="OWASP ASVS 5.0 V1.2.5",
                        root_cause=f"Kode memanggil `{func_name}()` yang mengeksekusi string sebagai kode Python.",
                        business_impact="Jika menerima input tidak tepercaya, dapat memicu Arbitrary Code Execution.",
                        remediation="Ganti dengan `ast.literal_eval()` untuk data literal atau parser/dispatch table eksplisit.",
                        retest_plan="Verifikasi pemanggilan `eval`/`exec` telah dihapus melalui SAST ulang.",
                        source_capability=CAPABILITY_ID,
                    )
                )

            # 2. subprocess(..., shell=True)
            if func_name.startswith("subprocess.") and self._has_kwarg_bool(node, "shell", True):
                findings.append(
                    AegisFinding(
                        finding_id=f"SAST-PY-SUBPROCESS-SHELL-{rel_path}:{lineno}",
                        title="Pemanggilan Subprocess dengan shell=True",
                        affected_component=f"{rel_path}:{lineno}",
                        sanitized_evidence=f"AST Call '{func_name}(..., shell=True)' pada baris {lineno}.",
                        validation_status=FindingStatus.CONFIRMED,
                        confidence=0.92,
                        severity=Severity.HIGH,
                        cwe_id="CWE-78",
                        cvss_score=7.8,
                        asvs_ref="OWASP ASVS 5.0 V1.2.5",
                        root_cause="Proses eksternal dieksekusi melalui shell interpreter alih-alih list argumen terpisah.",
                        business_impact="Rentan terhadap OS Command Injection apabila argumen berasal dari input eksternal.",
                        remediation="Gunakan list argumen eksplisit dengan `shell=False` dan validasi allowlist parameter.",
                        retest_plan="Jalankan SAST ulang dan pastikan seluruh pemanggilan subprocess memakai `shell=False`.",
                        source_capability=CAPABILITY_ID,
                    )
                )

            # 3. TLS certificate verification disabled: verify=False
            if self._has_kwarg_bool(node, "verify", False) and any(
                tok in func_name for tok in ("requests.", "httpx.", "get", "post", "request", "Client")
            ):
                findings.append(
                    AegisFinding(
                        finding_id=f"SAST-PY-TLS-VERIFY-OFF-{rel_path}:{lineno}",
                        title="Verifikasi Sertifikat TLS Dinonaktifkan (verify=False)",
                        affected_component=f"{rel_path}:{lineno}",
                        sanitized_evidence=f"AST Call '{func_name}(..., verify=False)' pada baris {lineno}.",
                        validation_status=FindingStatus.CONFIRMED,
                        confidence=0.94,
                        severity=Severity.MEDIUM,
                        cwe_id="CWE-295",
                        cvss_score=5.9,
                        asvs_ref="OWASP ASVS 5.0 V12.2.1",
                        root_cause="Klien HTTP menonaktifkan verifikasi sertifikat TLS pada panggilan keluar.",
                        business_impact="Komunikasi keluar rentan terhadap serangan Man-in-the-Middle (MitM).",
                        remediation="Hapus `verify=False` dan gunakan CA bundle resmi atau trust store internal.",
                        retest_plan="Pastikan seluruh permintaan HTTPS memverifikasi sertifikat secara default.",
                        source_capability=CAPABILITY_ID,
                    )
                )

            # 4. Weak cryptographic hashes (md5/sha1)
            if func_name in {"hashlib.md5", "hashlib.sha1"} and not self._has_kwarg_bool(
                node, "usedforsecurity", False
            ):
                findings.append(
                    AegisFinding(
                        finding_id=f"SAST-PY-WEAK-HASH-{rel_path}:{lineno}",
                        title=f"Penggunaan Algoritma Hash Kriptografi Lemah ({func_name})",
                        affected_component=f"{rel_path}:{lineno}",
                        sanitized_evidence=f"AST Call '{func_name}()' tanpa `usedforsecurity=False` pada baris {lineno}.",
                        validation_status=FindingStatus.INDICATION,
                        confidence=0.78,
                        severity=Severity.LOW,
                        cwe_id="CWE-328",
                        cvss_score=3.7,
                        asvs_ref="OWASP ASVS 5.0 V11.4.1",
                        root_cause="Fungsi hash lawas (MD5/SHA-1) digunakan tanpa deklarasi non-kriptografis.",
                        business_impact="Rentan terhadap kolisi jika dipakai untuk integritas, token, atau password.",
                        remediation="Gunakan `hashlib.sha256` untuk integritas atau `argon2`/`scrypt` untuk password; atau tambahkan `usedforsecurity=False` jika hanya checksum non-keamanan.",
                        retest_plan="Verifikasi tidak ada penggunaan MD5/SHA-1 pada fungsi keamanan.",
                        source_capability=CAPABILITY_ID,
                    )
                )

            # 5. Dynamic SQL Injection in .execute() / .executemany() (CWE-89)
            if func_name.endswith((".execute", ".executemany")) and node.args:
                arg0 = node.args[0]
                is_dynamic_sql = isinstance(arg0, (ast.JoinedStr, ast.BinOp)) or (
                    isinstance(arg0, ast.Call)
                    and self._extract_call_name(arg0.func).endswith(".format")
                )
                if is_dynamic_sql:
                    seg = ast.get_source_segment(content, arg0) or ""
                    if SQL_KEYWORD_RE.search(seg):
                        findings.append(
                            AegisFinding(
                                finding_id=f"SAST-PY-SQLI-{rel_path}:{lineno}",
                                title="Potensi SQL Injection: Query SQL Dibangun dengan Interpolasi/Konkatenasi String",
                                affected_component=f"{rel_path}:{lineno}",
                                sanitized_evidence=f"AST Call '{func_name}()' menggunakan query dinamis pada baris {lineno}: {self.sanitizer.sanitize(seg[:160]).sanitized_text}",
                                validation_status=FindingStatus.CONFIRMED,
                                confidence=0.92,
                                severity=Severity.HIGH,
                                cwe_id="CWE-89",
                                cvss_score=8.6,
                                asvs_ref="OWASP ASVS 5.0 V1.2.4",
                                root_cause="Query SQL menggabungkan variabel langsung lewat f-string, operator `+`/`%`, atau `.format()` alih-alih parameter binding.",
                                business_impact="Penyerang berpotensi membaca, memodifikasi, atau menghapus data basis data tanpa otorisasi.",
                                remediation="Gunakan parameterized query / prepared statement (mis. `cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))`) atau ORM query builder yang terikat parameter.",
                                retest_plan="Jalankan SAST ulang dan pastikan seluruh pemanggilan `.execute()` memakai placeholder parameter tanpa interpolasi string.",
                                source_capability=CAPABILITY_ID,
                            )
                        )

            # 6. Unsafe Deserialization: pickle/marshal/yaml.load without SafeLoader (CWE-502)
            if func_name in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load"} or (
                func_name == "yaml.load" and not self._has_safe_yaml_loader(node)
            ):
                findings.append(
                    AegisFinding(
                        finding_id=f"SAST-PY-UNSAFE-DESER-{rel_path}:{lineno}",
                        title=f"Deserialisasi Tidak Aman ({func_name})",
                        affected_component=f"{rel_path}:{lineno}",
                        sanitized_evidence=f"AST Call '{func_name}()' terdeteksi pada baris {lineno}.",
                        validation_status=FindingStatus.CONFIRMED,
                        confidence=0.93,
                        severity=Severity.HIGH,
                        cwe_id="CWE-502",
                        cvss_score=8.1,
                        asvs_ref="OWASP ASVS 5.0 V1.5.2",
                        root_cause=f"Pemanggilan `{func_name}` dapat mengeksekusi objek/kode arbitrer bila menerima payload tak tepercaya.",
                        business_impact="Risiko Remote Code Execution (RCE) atau manipulasi objek internal layanan.",
                        remediation="Ganti dengan `json.loads()` atau `yaml.safe_load()` (atau `Loader=yaml.SafeLoader`) untuk data terstruktur.",
                        retest_plan="Verifikasi tidak ada pemanggilan `pickle.loads`/`yaml.load` tak aman pada kode produksi.",
                        source_capability=CAPABILITY_ID,
                    )
                )

        # 7. Missing AuthZ / Potential IDOR/BOLA on Python Mutating Route Handlers (FastAPI / Flask)
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not fn.decorator_list:
                continue
            fn_src = ast.get_source_segment(content, fn) or ""
            for dec in fn.decorator_list:
                if not isinstance(dec, ast.Call):
                    continue
                dec_name = self._extract_call_name(dec.func).lower()
                is_mutating_route = dec_name.endswith((".delete", ".put", ".patch"))
                if not is_mutating_route and dec_name.endswith(".route"):
                    dec_src = (ast.get_source_segment(content, dec) or "").upper()
                    is_mutating_route = any(m in dec_src for m in ("DELETE", "PUT", "PATCH"))
                if not is_mutating_route or not dec.args:
                    continue
                route_arg = dec.args[0]
                route_path = route_arg.value if isinstance(route_arg, ast.Constant) and isinstance(route_arg.value, str) else ""
                has_object_id_param = ("{" in route_path and "}" in route_path) or ("<" in route_path and ">" in route_path)
                if has_object_id_param and not AUTH_GUARD_RE.search(fn_src):
                    findings.append(
                        AegisFinding(
                            finding_id=f"SAST-PY-ROUTE-NO-AUTHZ-{rel_path}:{fn.lineno}",
                            title=f"Indikasi Endpoint Mutasi Tanpa Kontrol AuthN/AuthZ ({route_path} — Potensi BOLA/IDOR)",
                            affected_component=f"{rel_path}:{fn.lineno} ({fn.name})",
                            sanitized_evidence=f"Route mutasi `{dec_name}({route_path!r})` pada fungsi `{fn.name}` tidak menampilkan dependensi/guard autentikasi maupun otorisasi objek.",
                            validation_status=FindingStatus.INDICATION,
                            confidence=0.84,
                            severity=Severity.HIGH,
                            cwe_id="CWE-639",
                            cvss_score=7.5,
                            asvs_ref="OWASP ASVS 5.0 V4.1.1",
                            root_cause="Handler endpoint mutasi berparameter ID tidak secara eksplisit memverifikasi identitas pengguna dan kepemilikan objek (BOLA/IDOR).",
                            business_impact="Pengguna tak berwenang berpotensi mengubah atau menghapus data milik pengguna lain hanya dengan mengganti ID objek.",
                            remediation="Tambahkan dependency autentikasi (`Depends(get_current_user)` / `@login_required`) serta verifikasi eksplisit `record.owner_id == current_user.id` (atau RBAC admin) sebelum melakukan mutasi.",
                            retest_plan="Tambahkan integration test memastikan permintaan tanpa token (HTTP 401) dan permintaan lintas-pemilik (HTTP 403) ditolak.",
                            source_capability=CAPABILITY_ID,
                        )
                    )

        return findings

    def _scan_js_ts_patterns(self, rel_path: str, content: str) -> list[AegisFinding]:
        findings: list[AegisFinding] = []
        for lineno, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith(("//", "*", "/*")):
                continue
            for code_tag, title, pat, sev, cwe, cvss, rem in JS_DANGEROUS_PATTERNS:
                if pat.search(line):
                    if code_tag == "ROUTE-NO-AUTHZ" and AUTH_GUARD_RE.search(line):
                        continue
                    findings.append(
                        AegisFinding(
                            finding_id=f"SAST-JS-{code_tag}-{rel_path}:{lineno}",
                            title=title,
                            affected_component=f"{rel_path}:{lineno}",
                            sanitized_evidence=f"Baris {lineno}: {self.sanitizer.sanitize(stripped[:180]).sanitized_text}",
                            validation_status=FindingStatus.INDICATION,
                            confidence=0.85,
                            severity=sev,
                            cwe_id=cwe,
                            cvss_score=cvss,
                            asvs_ref="OWASP ASVS 5.0 V1.2",
                            root_cause=f"Pola berisiko JS/TS `{code_tag}` terdeteksi secara statis pada baris {lineno}.",
                            business_impact="Berpotensi memicu eksekusi skrip/perintah tidak sah atau akses mutasi tanpa otorisasi.",
                            remediation=rem,
                            retest_plan=f"Jalankan SAST ulang dan pastikan pola `{code_tag}` pada `{rel_path}:{lineno}` telah diganti pendekatan aman.",
                            source_capability=CAPABILITY_ID,
                        )
                    )
        return findings

    @staticmethod
    def _has_safe_yaml_loader(call: ast.Call) -> bool:
        for kw in call.keywords:
            if kw.arg == "Loader":
                val = LocalSastAuditor._extract_call_name(kw.value)
                if "SafeLoader" in val or "BaseLoader" in val:
                    return True
        return False

    @staticmethod
    def _extract_call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = LocalSastAuditor._extract_call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""

    @staticmethod
    def _has_kwarg_bool(call: ast.Call, kw_name: str, expected: bool) -> bool:
        for kw in call.keywords:
            if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is expected:
                return True
        return False
