---
name: aegis-host-ai-takeover
version: 1.0.0
description: Protocol for the Host AI (Antigravity) to temporarily replace AEGIS reasoning agent seats in parallel using subagents when no standalone LLM API/local GPU model is attached.
permissions:
  - read_findings
  - read_reports
  - write_reports
  - write_memory_lessons
standards:
  - OWASP ASVS 5.0
  - OWASP WSTG 4.2
  - FIRST CVSS v3.1
  - Defensive Only (Zero Exploit Generation)
---

# AEGIS Host-AI Parallel Takeover Skill

## When to Use
Use this workflow whenever the operator runs an AEGIS website or source-code audit without a configured external/local LLM model and wants the Host AI (Antigravity) to actively fill AEGIS's AI-reasoning agent seats in parallel.

## Execution Protocol (Deterministic Evidence + Parallel Host-AI Reasoning + QA Gate)

1. **Collect Verified Evidence Deterministically (Tier 0):**
   - Run `uv run aegis analyze <url> --no-pdf` (or `audit-local` / `audit-contract` for Mode D) to collect sanitized DNS, HTTP, TLS, DOM, SAST, SCA, and OpenAPI evidence into `reports/aegis_report_<id>.json`.
2. **Launch 4 Parallel Host-AI Subagents (Occupying AEGIS Reasoning Seats Simultaneously):**
   - `aegis_root_cause_analyst` -> occupies `root_cause_analysis` + `autonomous_research` (deep architectural root cause, framework-specific security nuances, conceptual threat scenarios).
   - `aegis_remediation_architect` -> occupies `remediation` (stack-matched production configs, rollout order, compatibility risks, rollback procedures).
   - `aegis_business_translator` -> occupies Business Owner communication (plain Indonesian narrative, domain-tailored business impact & decision roadmap).
   - `aegis_qa_skeptic` -> occupies Independent Adversarial QA Review + `finding_validation` (detects blind spots, overclaiming, stack mismatches, and extracts lessons learned).
3. **Merge & Validate via AEGIS Host-AI Bridge:**
   - Save synthesized `HostAiOverlay` JSON and run `uv run aegis apply-ai-overlay <report_json> <overlay_json> --pdf`.
   - AEGIS sanitizes all AI text, merges enrichments without altering raw evidence, persists lessons to SQLite, runs the **10-Check Independent QA Gate**, and outputs updated **Report A (Business Owner PDF)**, **Report B (Technical PDF/JSON)**, and **Report C (Internal AI Telemetry showing `HOST_AI_PARALLEL`)**.

## Safety Constraints
- Never fabricate internal code paths, database schemas, or unverified vulnerabilities in black-box Mode A/B.
- Never generate exploit payloads or active attack scripts.
- All Host-AI outputs must pass `UntrustedDataSanitizer` and the 10-check `ReportQualityAssuranceGate`.
