"""Tests for 5-Layer SQLite Persistent Memory, Client Isolation, and Hybrid Model Routing."""

from __future__ import annotations

from pathlib import Path

from aegis.memory.store import AegisMemoryStore
from aegis.models import ConfidentialityLevel, DataHandlingPolicy, ModelTier, ReflectionRecord
from aegis.routing.model_router import HybridModelRouter


def test_five_layer_memory_and_client_isolation(tmp_path: Path) -> None:
    store = AegisMemoryStore(
        db_path=tmp_path / "aegis_test.db",
        client_data_dir=tmp_path / "client_data",
    )
    id1 = store.put(
        "semantic",
        "owasp-asvs-5",
        "OWASP ASVS 5.0 defines modern cloud-native web security verification controls.",
        "owasp.org",
    )
    # Deduplication increments version instead of duplicating row
    id2 = store.put(
        "semantic",
        "owasp-asvs-5",
        "OWASP ASVS 5.0 defines modern cloud-native web security verification controls.",
        "owasp.org",
    )
    assert id1 == id2

    store.put("short_term", "active-session", "temporary scratch note", "orchestrator")
    assert store.clear_short_term() == 1

    hits = store.search("OWASP ASVS", layer="semantic")
    assert len(hits) == 1
    assert hits[0]["version"] == 2

    store.record_reflection(
        ReflectionRecord(
            agent_id="security_audit",
            task_id="t-1",
            outcome="FAILURE",
            error_classification="TIMEOUT",
            root_cause="Target slow",
            lesson_learned="Increase read timeout or retry politely within rate limit.",
            proposed_improvement="Add bounded backoff.",
            proposed_test_case="test_passive_web_timeout_handling",
        )
    )
    stats = store.stats()
    assert stats["lessons_learned"] == 1

    client_file = store.save_client_artifact("client-abc", "finding.json", '{"secret":"isolated"}')
    assert client_file.exists()
    assert "client-abc" in str(client_file)
    # Ensure client artifact text is NOT mixed into general semantic memory
    assert store.search("isolated", layer="semantic") == []


def test_deterministic_tier0_zero_token_routing_and_privacy_gate() -> None:
    router = HybridModelRouter()
    d0 = router.route(task_type="http_header_check", deterministic_capable=True)
    assert d0.tier == ModelTier.TIER_0_DETERMINISTIC
    assert d0.estimated_cost_per_1k_tokens == 0.0
    assert d0.external_call_allowed is False

    # Restricted client data without explicit external LLM consent MUST block cloud providers
    d_priv = router.route(
        task_type="root_cause_reasoning",
        deterministic_capable=False,
        complexity="high",
        data_policy=DataHandlingPolicy(
            confidentiality=ConfidentialityLevel.RESTRICTED, allow_external_llm=False
        ),
    )
    assert d_priv.external_call_allowed is False
    assert d_priv.tier == ModelTier.TIER_0_DETERMINISTIC

    # Authorized external reasoning routes cleanly to Tier 2
    d_auth = router.route(
        task_type="architecture_review",
        deterministic_capable=False,
        complexity="high",
        data_policy=DataHandlingPolicy(
            confidentiality=ConfidentialityLevel.PUBLIC, allow_external_llm=True
        ),
    )
    assert d_auth.tier == ModelTier.TIER_2_REASONING
    assert d_auth.external_call_allowed is True
