"""AEGIS V6 Multi-Agent Consensus, Disagreement & Hallucination Detection Engine.

Explicitly detects contradictions across agent outputs (Audit vs CVSS Scoring, Validation vs Evidence,
Threat Modeling vs Observed Controls, Remediation vs Actual Tech Stack, and Peer Agent Disputes),
surfacing them transparently and resolving conservatively instead of silently masking conflicts.
"""

from __future__ import annotations

from typing import Any

from aegis.intelligence.scoring import calculate_cvss31
from aegis.models import (
    AegisFinding,
    AgentDisagreement,
    ConsensusReport,
    FindingStatus,
    Severity,
    ThreatScenario,
    WebsiteProfile,
)


class MultiAgentConsensusEngine:
    """Detects inter-agent disagreements, hallucinated stack advice, and unsupported claims."""

    def evaluate(
        self,
        *,
        findings: list[AegisFinding],
        profile: WebsiteProfile | None = None,
        threats: list[ThreatScenario] | None = None,
        peer_opinions: list[dict[str, Any]] | None = None,
    ) -> tuple[list[AegisFinding], ConsensusReport]:
        disagreements: list[AgentDisagreement] = []
        hallucination_flags: list[str] = []
        total_checks = 0
        agreements = 0

        finding_ids = {f.finding_id for f in findings}
        by_id = {f.finding_id: f for f in findings}
        updated_map: dict[str, AegisFinding] = dict(by_id)

        # 1. SecurityAuditAgent Severity vs FIRST CVSS v3.1 Mathematical Severity Band
        for f in findings:
            if f.severity == Severity.INFO or not f.cvss_vector:
                continue
            total_checks += 1
            try:
                calc = calculate_cvss31(f.cvss_vector)
                if calc.severity != f.severity:
                    disagreements.append(
                        AgentDisagreement(
                            disagreement_id=f"DIS-CVSS-{f.finding_id}",
                            topic=f"Severity vs CVSS v3.1 pada {f.finding_id}",
                            agent_a="security_audit",
                            position_a=f"Severity={f.severity.value}",
                            agent_b="cvss_v31_scorer",
                            position_b=f"CVSS={calc.score} ({calc.severity.value}) dari {f.cvss_vector}",
                            resolution_strategy="CVSS_SPEC_ALIGNMENT",
                            resolved_outcome=f"Diselaraskan ke {calc.severity.value} sesuai skor CVSS v3.1 ({calc.score}).",
                            requires_human_review=False,
                        )
                    )
                    updated_map[f.finding_id] = updated_map[f.finding_id].model_copy(
                        update={"severity": calc.severity}
                    )
                else:
                    agreements += 1
            except ValueError:
                hallucination_flags.append(f"Vektor CVSS v3.1 tidak valid pada {f.finding_id}: {f.cvss_vector}")

        # 2. FindingValidationAgent Status vs Evidence Confidence & Independent Evidence Grounding
        placeholder_evidence = {"", "n/a", "none", "null", "unknown", "assumed", "consensus", "agreed"}
        for f in findings:
            total_checks += 1
            ev_clean = (f.sanitized_evidence or "").strip()
            has_observable_evidence = len(ev_clean) >= 8 and ev_clean.lower() not in placeholder_evidence
            overclaimed_version = (
                f.finding_id.startswith("WEB-DEP-OUTDATED-")
                and f.validation_status == FindingStatus.CONFIRMED
            )
            low_conf_confirmed = (
                f.validation_status == FindingStatus.CONFIRMED and f.confidence < 0.80
            )
            ungrounded_confirmed = (
                f.validation_status == FindingStatus.CONFIRMED and not has_observable_evidence
            )
            if overclaimed_version or low_conf_confirmed or ungrounded_confirmed:
                reason_pos = (
                    "Klaim CONFIRMED tanpa bukti observasi independen yang memadai (min 8 karakter non-placeholder)"
                    if ungrounded_confirmed
                    else "Bukti berbasis versi/keyakinan < 0.80 wajib berstatus POTENTIAL"
                )
                if ungrounded_confirmed:
                    hallucination_flags.append(
                        f"UNSUPPORTED_CLAIM: `{f.finding_id}` berstatus CONFIRMED tanpa bukti independen yang dapat diverifikasi."
                    )
                disagreements.append(
                    AgentDisagreement(
                        disagreement_id=f"DIS-VAL-{f.finding_id}",
                        topic=f"Status validasi CONFIRMED pada {f.finding_id}",
                        agent_a="security_audit",
                        position_a=f"Status={f.validation_status.value}, confidence={f.confidence}, evidence_len={len(ev_clean)}",
                        agent_b="finding_validation_consensus",
                        position_b=reason_pos,
                        resolution_strategy="CONSERVATIVE_DOWNGRADE",
                        resolved_outcome="Diturunkan otomatis ke POTENTIAL agar tidak overclaim.",
                        requires_human_review=ungrounded_confirmed,
                    )
                )
                updated_map[f.finding_id] = updated_map[f.finding_id].model_copy(
                    update={"validation_status": FindingStatus.POTENTIAL}
                )
            else:
                agreements += 1

        # 3. ThreatModelingAgent Claims vs Actual Findings (evidence-gating anti-hallucination)
        has_cookie_finding = any(fid.startswith("WEB-COOKIE-") for fid in finding_ids)
        for t in threats or []:
            total_checks += 1
            bad_refs = [rid for rid in t.related_finding_ids if rid not in finding_ids]
            cookie_hallucination = (
                t.evidence_backed
                and not has_cookie_finding
                and any("cookie" in c.lower() for c in t.failed_or_missing_controls)
            )
            if bad_refs or cookie_hallucination:
                msg = (
                    f"Threat `{t.threat_id}` mereferensikan finding tidak ada ({bad_refs})"
                    if bad_refs
                    else f"Threat `{t.threat_id}` mengklaim kegagalan cookie (`evidence_backed=True`) padahal tidak ada temuan cookie."
                )
                hallucination_flags.append(msg)
                disagreements.append(
                    AgentDisagreement(
                        disagreement_id=f"DIS-THREAT-{t.threat_id}",
                        topic=f"Evidence grounding untuk {t.threat_id}",
                        agent_a="threat_modeling",
                        position_a=f"evidence_backed={t.evidence_backed}",
                        agent_b="evidence_grounding_verifier",
                        position_b=msg,
                        resolution_strategy="EVIDENCE_GROUNDING_FLAG",
                        resolved_outcome="Ditandai sebagai hallucination_flag untuk ditinjau/dikoreksi.",
                        requires_human_review=True,
                    )
                )
            else:
                agreements += 1

        # 4. RemediationAgent Stack Alignment vs WebsiteProfile (hallucination drift detector)
        if profile is not None:
            stack_low = " ".join(t.name.lower() for t in profile.tech_stack)
            has_react_next = any(k in stack_low for k in ("next.js", "react"))
            has_firebase = "firebase" in stack_low
            spf_policy = str((profile.email_security or {}).get("spf_policy", "")).lower()

            for f in findings:
                total_checks += 1
                rl = f.remediation_layers
                text_blob = " ".join(
                    [
                        f.remediation or "",
                        (rl.defensive_code_guidance or "") if rl else "",
                        (rl.permanent_remediation or "") if rl else "",
                    ]
                ).lower()
                drift_reason = ""
                if not has_firebase and ("firebase.json" in text_blob or "firestore.rules" in text_blob):
                    drift_reason = f"Temuan `{f.finding_id}` menyebut artefak Firebase padahal stack target bukan Firebase."
                elif not has_react_next and "dangerouslysetinnerhtml" in text_blob:
                    drift_reason = f"Temuan `{f.finding_id}` menyebut API React (`dangerouslySetInnerHTML`) padahal stack bukan React/Next.js."
                elif spf_policy == "missing" and f.finding_id.startswith("DNS-SPF-") and "spf ganda" in text_blob:
                    drift_reason = f"Temuan `{f.finding_id}` menyebut 'SPF ganda' padahal bukti DNS menunjukkan `spf_policy=missing`."

                if drift_reason:
                    hallucination_flags.append(drift_reason)
                    disagreements.append(
                        AgentDisagreement(
                            disagreement_id=f"DIS-STACK-{f.finding_id}",
                            topic=f"Stack alignment remediasi {f.finding_id}",
                            agent_a="remediation",
                            position_a="Rekomendasi memuat istilah teknologi lintas-stack",
                            agent_b="website_profile_verifier",
                            position_b=drift_reason,
                            resolution_strategy="STACK_DRIFT_FLAG",
                            resolved_outcome="Ditandai untuk koreksi stack sebelum pengiriman klien.",
                            requires_human_review=True,
                        )
                    )
                else:
                    agreements += 1

        # 5. Explicit Peer / Host-AI Agent Disagreement & Anti-Echo-Chamber Independent-Evidence Check
        for idx, opinion in enumerate(peer_opinions or [], start=1):
            fid = str(opinion.get("finding_id", ""))
            if fid not in updated_map:
                continue
            total_checks += 1
            orig = by_id[fid]
            cur = updated_map[fid]
            peer_agent = str(opinion.get("agent", f"peer_agent_{idx}"))
            peer_sev = str(opinion.get("proposed_severity", "")).upper()
            peer_status = str(opinion.get("proposed_status", "")).upper()
            reason = str(opinion.get("reason", "Penilaian peer berbeda."))
            peer_evidence_ref = str(opinion.get("evidence_ref", "")).strip()
            peer_explicit_no_evidence = opinion.get("independent_evidence") is False

            ev_clean = (orig.sanitized_evidence or "").strip()
            has_finding_evidence = len(ev_clean) >= 8 and ev_clean.lower() not in placeholder_evidence

            agrees_with_orig = (not peer_sev or peer_sev == orig.severity.value) and (
                not peer_status or peer_status == orig.validation_status.value
            )
            conflict = (peer_sev and peer_sev != cur.severity.value) or (
                peer_status and peer_status != cur.validation_status.value
            )

            # V7 Rule (Section E): Check unverified echo-chamber agreement BEFORE conflict resolution!
            if agrees_with_orig and (
                (not has_finding_evidence)
                or peer_explicit_no_evidence
                or (peer_status == "CONFIRMED" and not peer_evidence_ref and not has_finding_evidence)
            ):
                msg = (
                    f"UNVERIFIED_CONSENSUS: Kesepakatan antara pipeline dan `{peer_agent}` pada `{fid}` "
                    "tidak didukung bukti independen yang dapat diverifikasi; tidak dianggap kebenaran terverifikasi."
                )
                hallucination_flags.append(msg)
                disagreements.append(
                    AgentDisagreement(
                        disagreement_id=f"DIS-UNVERIFIED-CONSENSUS-{idx}-{fid}",
                        topic=f"Konsensus tanpa bukti independen pada {fid}",
                        agent_a="aegis_deterministic_pipeline",
                        position_a=f"Status={orig.validation_status.value}, evidence_len={len(ev_clean)}",
                        agent_b=peer_agent,
                        position_b=f"Sepakat tanpa bukti independen ({reason})",
                        resolution_strategy="REJECT_UNVERIFIED_CONSENSUS",
                        resolved_outcome="Konsensus ditolak sebagai kebenaran terverifikasi; status diturunkan ke POTENTIAL.",
                        requires_human_review=True,
                    )
                )
                updated_map[fid] = cur.model_copy(update={"validation_status": FindingStatus.POTENTIAL})
            elif conflict:
                is_high = cur.severity in {Severity.CRITICAL, Severity.HIGH} or peer_sev in {"CRITICAL", "HIGH"}
                disagreements.append(
                    AgentDisagreement(
                        disagreement_id=f"DIS-PEER-{idx}-{fid}",
                        topic=f"Ketidaksepakatan antar-agent pada {fid}",
                        agent_a="aegis_deterministic_pipeline",
                        position_a=f"Severity={cur.severity.value}, Status={cur.validation_status.value}",
                        agent_b=peer_agent,
                        position_b=f"Severity={peer_sev or cur.severity.value}, Status={peer_status or cur.validation_status.value} ({reason})",
                        resolution_strategy="EVIDENCE_BOUND_ESCALATION" if is_high else "RECORDED_FOR_QA_REVIEW",
                        resolved_outcome="Dicatat eksplisit pada ConsensusReport; review manusia diperlukan bila High/Critical.",
                        requires_human_review=is_high,
                    )
                )
            else:
                agreements += 1

        score = round(agreements / total_checks, 4) if total_checks else 1.0
        report = ConsensusReport(
            total_checks=total_checks,
            agreements=agreements,
            disagreements=disagreements,
            hallucination_flags=hallucination_flags,
            consensus_score=score,
        )
        return [updated_map[f.finding_id] for f in findings], report
