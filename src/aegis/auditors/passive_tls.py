"""Passive TLS Certificate & Protocol Inspector using Python stdlib ssl (Zero AGPL)."""

from __future__ import annotations

import socket
import ssl
from datetime import UTC, datetime

from aegis.governance.scope_guardian import AuthorizationScopeGuardian
from aegis.models import (
    AegisFinding,
    AuthorizationContract,
    FindingStatus,
    OperationMode,
    Severity,
)

CAPABILITY_ID = "cap.audit.passive_tls_inspect"


class PassiveTlsInspector:
    """Performs a single standard TLS handshake to verify protocol version, cipher, and certificate expiry."""

    def __init__(self, guardian: AuthorizationScopeGuardian, timeout: float = 8.0) -> None:
        self.guardian = guardian
        self.timeout = timeout

    def inspect_host(
        self,
        host: str,
        port: int,
        contract: AuthorizationContract | None = None,
        *,
        sandbox_localhost_only: bool = False,
    ) -> dict[str, object]:
        target = f"https://{host}:{port}"
        decision = self.guardian.authorize(
            contract=contract,
            target=target,
            method="tls_inspect",
            capability_id=CAPABILITY_ID,
            mode=OperationMode.MODE_B_DEEP_WEBSITE,
            sandbox_localhost_only=sandbox_localhost_only,
        )
        ctx = ssl.create_default_context()
        findings: list[AegisFinding] = []
        protocol_version = "unknown"
        cipher_info: tuple[str, str, int] | None = None
        not_after_iso: str | None = None

        try:
            with (
                socket.create_connection((host, port), timeout=self.timeout) as sock,
                ctx.wrap_socket(sock, server_hostname=host) as tls_sock,
            ):
                protocol_version = tls_sock.version() or "unknown"
                cipher_info = tls_sock.cipher()
                cert = tls_sock.getpeercert() or {}
                not_after = cert.get("notAfter")
                if isinstance(not_after, str):
                    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=UTC
                    )
                    not_after_iso = expiry.isoformat()
                    days_left = (expiry - datetime.now(UTC)).days
                    if days_left < 0:
                        findings.append(
                            AegisFinding(
                                finding_id="TLS-CERT-EXPIRED",
                                title="Sertifikat TLS Telah Kadaluwarsa",
                                affected_component=target,
                                sanitized_evidence=f"Certificate notAfter={not_after_iso}",
                                validation_status=FindingStatus.CONFIRMED,
                                confidence=0.99,
                                severity=Severity.HIGH,
                                cwe_id="CWE-298",
                                cvss_score=7.4,
                                asvs_ref="OWASP ASVS 5.0 V12.2.1",
                                root_cause="Perpanjangan sertifikat TLS otomatis/manual belum berjalan.",
                                business_impact="Pengguna menerima peringatan keamanan browser dan integritas autentikasi server terganggu.",
                                remediation="Perbarui sertifikat TLS segera dan aktifkan otomasi pembaruan (ACME/Let's Encrypt).",
                                retest_plan="Lakukan inspeksi TLS ulang dan pastikan masa berlaku > 30 hari.",
                                source_capability=CAPABILITY_ID,
                            )
                        )
                    elif days_left < 30:
                        findings.append(
                            AegisFinding(
                                finding_id="TLS-CERT-EXPIRING-SOON",
                                title=f"Sertifikat TLS Akan Kadaluwarsa dalam {days_left} Hari",
                                affected_component=target,
                                sanitized_evidence=f"Certificate notAfter={not_after_iso} ({days_left} hari tersisa)",
                                validation_status=FindingStatus.CONFIRMED,
                                confidence=0.99,
                                severity=Severity.LOW,
                                cwe_id="CWE-298",
                                cvss_score=3.1,
                                asvs_ref="OWASP ASVS 5.0 V12.2.1",
                                root_cause="Siklus rotasi sertifikat mendekati batas akhir.",
                                business_impact="Risiko gangguan layanan apabila sertifikat kedaluwarsa sebelum diperpanjang.",
                                remediation="Jadwalkan rotasi sertifikat sebelum H-14.",
                                retest_plan="Verifikasi tanggal `notAfter` sertifikat baru.",
                                source_capability=CAPABILITY_ID,
                            )
                        )
                if protocol_version in {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}:
                    findings.append(
                        AegisFinding(
                            finding_id="TLS-DEPRECATED-PROTOCOL",
                            title=f"Protokol TLS Usang Ternegosiasi ({protocol_version})",
                            affected_component=target,
                            sanitized_evidence=f"Negotiated protocol: {protocol_version}; cipher: {cipher_info}",
                            validation_status=FindingStatus.CONFIRMED,
                            confidence=0.98,
                            severity=Severity.HIGH,
                            cwe_id="CWE-327",
                            cvss_score=7.4,
                            asvs_ref="OWASP ASVS 5.0 V12.1.1",
                            root_cause="Konfigurasi server TLS masih mengizinkan versi protokol lama.",
                            business_impact="Rentan terhadap kelemahan kriptografi protokol lawas.",
                            remediation="Nonaktifkan TLS 1.0/1.1; aktifkan hanya TLS 1.2+ dan TLS 1.3.",
                            retest_plan="Inspeksi handshake TLS dan pastikan minimum TLSv1.2.",
                            source_capability=CAPABILITY_ID,
                        )
                    )
        except ssl.SSLCertVerificationError as exc:
            findings.append(
                AegisFinding(
                    finding_id="TLS-CERT-INVALID",
                    title="Verifikasi Rantai Sertifikat TLS Gagal",
                    affected_component=target,
                    sanitized_evidence=f"SSLCertVerificationError: {exc.verify_message}",
                    validation_status=FindingStatus.CONFIRMED,
                    confidence=0.97,
                    severity=Severity.HIGH,
                    cwe_id="CWE-295",
                    cvss_score=7.4,
                    asvs_ref="OWASP ASVS 5.0 V12.2.1",
                    root_cause="Sertifikat self-signed, rantai intermediate tidak lengkap, atau hostname tidak cocok.",
                    business_impact="Klien tidak dapat memverifikasi identitas server secara kriptografis.",
                    remediation="Pasang sertifikat valid dari CA tepercaya beserta fullchain intermediate yang cocok dengan hostname.",
                    retest_plan="Ulangi verifikasi TLS default trust store dan pastikan 0 error.",
                    source_capability=CAPABILITY_ID,
                )
            )

        return {
            "target": target,
            "audit_entry_hash": decision.audit_entry_hash,
            "protocol_version": protocol_version,
            "cipher": cipher_info,
            "certificate_not_after": not_after_iso,
            "findings": findings,
        }
