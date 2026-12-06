"""5-Layer SQLite Persistent Memory Engine with Hybrid FTS5 + sqlite-vec Semantic Search
and Strict Client Tenant Isolation."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import struct
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis.models import AdaptiveStrategyRule, BenchmarkMetrics, EpistemicStatus, ReflectionRecord

VALID_LAYERS = frozenset(
    {
        "short_term",
        "long_term",
        "episodic",
        "semantic",
        "procedural",
        "error",
        "strategy",
        "evaluation",
    }
)
VALID_EPISTEMIC = frozenset(s.value for s in EpistemicStatus)
EMBEDDING_DIM = 128
TOKEN_RE = re.compile(r"[a-z0-9_.-]{2,}")


def _local_hash_embedding(text: str, dim: int = EMBEDDING_DIM) -> list[float]:
    """Deterministic lightweight local hashing + character trigram embedding (0 GPU, 0 model download)."""
    vec = [0.0] * dim
    lowered = text.lower()
    tokens = TOKEN_RE.findall(lowered)
    features: list[str] = list(tokens)
    for tok in tokens:
        if len(tok) >= 4:
            for i in range(len(tok) - 2):
                features.append(f"3g:{tok[i : i + 3]}")
    for feat in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        val = int.from_bytes(digest, "little")
        idx = val % dim
        sign = 1.0 if (val & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(x * x for x in vec))
    if norm > 0.0:
        vec = [x / norm for x in vec]
    return vec


def _pack_float32(vec: list[float]) -> bytes:
    return struct.pack(f"<{len(vec)}f", *vec)


class AegisMemoryStore:
    """Stores short-term, long-term, episodic, semantic, and procedural memory in SQLite WAL
    with hybrid FTS5 lexical + sqlite-vec vector retrieval. Client engagement artifacts are
    strictly isolated under data/client_data/<engagement_id>/."""

    def __init__(self, db_path: Path | None = None, client_data_dir: Path | None = None) -> None:
        base = Path.cwd().resolve()
        self.db_path = db_path or (base / "data" / "aegis.db")
        self.client_data_dir = client_data_dir or (base / "data" / "client_data")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.vec_enabled = False
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            import sqlite_vec

            conn.enable_load_extension(True)
            sqlite_vec.load(conn)
            conn.enable_load_extension(False)
            self.vec_enabled = True
        except Exception:
            self.vec_enabled = False
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS memory_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    layer TEXT NOT NULL CHECK(layer IN (
                        'short_term','long_term','episodic','semantic','procedural',
                        'error','strategy','evaluation'
                    )),
                    content_hash TEXT NOT NULL,
                    topic TEXT NOT NULL,
                    content TEXT NOT NULL,
                    source TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    confidence REAL NOT NULL DEFAULT 0.8,
                    epistemic_status TEXT NOT NULL DEFAULT 'VERIFIED_FACT',
                    provenance TEXT NOT NULL DEFAULT '',
                    evidence_hash TEXT NOT NULL DEFAULT '',
                    verified_by TEXT NOT NULL DEFAULT '',
                    context_json TEXT NOT NULL DEFAULT '{}',
                    expires_at TEXT NOT NULL DEFAULT '',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(layer, content_hash)
                );

                CREATE TABLE IF NOT EXISTS memory_history (
                    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entry_id INTEGER NOT NULL,
                    version INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    previous_content TEXT NOT NULL DEFAULT '',
                    new_content TEXT NOT NULL,
                    previous_epistemic_status TEXT NOT NULL DEFAULT '',
                    new_epistemic_status TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    actor TEXT NOT NULL DEFAULT 'system',
                    changed_at TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
                    topic, content, source, content='memory_entries', content_rowid='id'
                );

                CREATE TRIGGER IF NOT EXISTS memory_ai AFTER INSERT ON memory_entries BEGIN
                    INSERT INTO memory_fts(rowid, topic, content, source)
                    VALUES (new.id, new.topic, new.content, new.source);
                END;

                CREATE TRIGGER IF NOT EXISTS memory_au AFTER UPDATE ON memory_entries BEGIN
                    INSERT INTO memory_fts(memory_fts, rowid, topic, content, source)
                    VALUES ('delete', old.id, old.topic, old.content, old.source);
                    INSERT INTO memory_fts(rowid, topic, content, source)
                    VALUES (new.id, new.topic, new.content, new.source);
                END;

                CREATE TABLE IF NOT EXISTS lessons_learned (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    error_classification TEXT,
                    root_cause TEXT,
                    lesson_learned TEXT NOT NULL,
                    proposed_improvement TEXT,
                    proposed_test_case TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS benchmark_runs (
                    run_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    target_fixture TEXT NOT NULL,
                    metrics_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS error_tracking (
                    error_signature TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    error_classification TEXT NOT NULL,
                    root_cause TEXT NOT NULL,
                    lesson_learned TEXT NOT NULL,
                    fix_applied TEXT NOT NULL DEFAULT '',
                    regression_test TEXT NOT NULL DEFAULT '',
                    resolution_status TEXT NOT NULL DEFAULT 'OPEN',
                    recurrence_count INTEGER NOT NULL DEFAULT 1,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );
                """
            )
            if self.vec_enabled:
                conn.execute(
                    f"""
                    CREATE VIRTUAL TABLE IF NOT EXISTS memory_vec USING vec0(
                        entry_id INTEGER PRIMARY KEY,
                        embedding float[{EMBEDDING_DIM}]
                    );
                    """
                )
            self._migrate_epistemic_columns(conn)

    @staticmethod
    def _migrate_epistemic_columns(conn: sqlite3.Connection) -> None:
        """Backward-compatible schema migration for existing V2-V6 SQLite databases."""
        ddl_row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='memory_entries'"
        ).fetchone()
        ddl_sql = str(ddl_row["sql"]) if ddl_row and ddl_row["sql"] else ""

        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(memory_entries)").fetchall()
        }
        migration_ddl = {
            "epistemic_status": "ALTER TABLE memory_entries ADD COLUMN epistemic_status TEXT NOT NULL DEFAULT 'VERIFIED_FACT'",
            "provenance": "ALTER TABLE memory_entries ADD COLUMN provenance TEXT NOT NULL DEFAULT ''",
            "evidence_hash": "ALTER TABLE memory_entries ADD COLUMN evidence_hash TEXT NOT NULL DEFAULT ''",
            "verified_by": "ALTER TABLE memory_entries ADD COLUMN verified_by TEXT NOT NULL DEFAULT ''",
            "context_json": "ALTER TABLE memory_entries ADD COLUMN context_json TEXT NOT NULL DEFAULT '{}'",
            "expires_at": "ALTER TABLE memory_entries ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''",
        }
        for col, stmt in migration_ddl.items():
            if col not in cols:
                conn.execute(stmt)

        # Upgrade legacy 5-layer CHECK constraint to full 8-layer cognitive memory
        if ddl_sql and "'strategy'" not in ddl_sql:
            conn.executescript(
                """
                DROP TRIGGER IF EXISTS memory_ai;
                DROP TRIGGER IF EXISTS memory_au;
                ALTER TABLE memory_entries RENAME TO _memory_entries_legacy;
                CREATE TABLE memory_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    layer TEXT NOT NULL CHECK(layer IN (
                        'short_term','long_term','episodic','semantic','procedural',
                        'error','strategy','evaluation'
                    )),
                    content_hash TEXT NOT NULL,
                    topic TEXT NOT NULL,
                    content TEXT NOT NULL,
                    source TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    confidence REAL NOT NULL DEFAULT 0.8,
                    epistemic_status TEXT NOT NULL DEFAULT 'VERIFIED_FACT',
                    provenance TEXT NOT NULL DEFAULT '',
                    evidence_hash TEXT NOT NULL DEFAULT '',
                    verified_by TEXT NOT NULL DEFAULT '',
                    context_json TEXT NOT NULL DEFAULT '{}',
                    expires_at TEXT NOT NULL DEFAULT '',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(layer, content_hash)
                );
                INSERT INTO memory_entries (
                    id, layer, content_hash, topic, content, source, version, confidence,
                    epistemic_status, provenance, evidence_hash, verified_by,
                    context_json, expires_at, tags_json, created_at, updated_at
                )
                SELECT
                    id, layer, content_hash, topic, content, source, version, confidence,
                    epistemic_status, provenance, evidence_hash, verified_by,
                    context_json, expires_at, tags_json, created_at, updated_at
                FROM _memory_entries_legacy;
                DROP TABLE _memory_entries_legacy;
                CREATE TRIGGER memory_ai AFTER INSERT ON memory_entries BEGIN
                    INSERT INTO memory_fts(rowid, topic, content, source)
                    VALUES (new.id, new.topic, new.content, new.source);
                END;
                CREATE TRIGGER memory_au AFTER UPDATE ON memory_entries BEGIN
                    INSERT INTO memory_fts(memory_fts, rowid, topic, content, source)
                    VALUES ('delete', old.id, old.topic, old.content, old.source);
                    INSERT INTO memory_fts(rowid, topic, content, source)
                    VALUES (new.id, new.topic, new.content, new.source);
                END;
                INSERT INTO memory_fts(memory_fts) VALUES('rebuild');
                """
            )

    def _upsert_vector(self, conn: sqlite3.Connection, row_id: int, text: str) -> None:
        if not self.vec_enabled:
            return
        blob = _pack_float32(_local_hash_embedding(text))
        conn.execute("DELETE FROM memory_vec WHERE entry_id = ?", (row_id,))
        conn.execute(
            "INSERT INTO memory_vec (entry_id, embedding) VALUES (?, ?)", (row_id, blob)
        )

    def put(
        self,
        layer: str,
        topic: str,
        content: str,
        source: str,
        *,
        confidence: float = 0.85,
        epistemic_status: EpistemicStatus | str = EpistemicStatus.VERIFIED_FACT,
        provenance: str = "",
        evidence_hash: str = "",
        verified_by: str = "",
        context: dict[str, Any] | None = None,
        expires_at: str = "",
        tags: list[str] | None = None,
    ) -> int:
        if layer not in VALID_LAYERS:
            raise ValueError(f"Invalid memory layer: {layer!r}")
        ep_val = (
            epistemic_status.value
            if isinstance(epistemic_status, EpistemicStatus)
            else str(epistemic_status)
        )
        if ep_val not in VALID_EPISTEMIC:
            raise ValueError(f"Invalid epistemic_status: {ep_val!r}")
        now = datetime.now(UTC).isoformat()
        digest = hashlib.sha256(f"{topic}::{content}".encode()).hexdigest()
        ev_hash = evidence_hash or hashlib.sha256(f"{source}::{content}".encode()).hexdigest()[:16]
        ctx_json = json.dumps(context or {}, ensure_ascii=False)
        tags_json = json.dumps(tags or [], ensure_ascii=False)
        embed_text = f"{topic} {content} {' '.join(tags or [])}"
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT id, version, content, epistemic_status FROM memory_entries WHERE layer = ? AND content_hash = ?",
                (layer, digest),
            ).fetchone()
            if existing:
                row_id = int(existing["id"])
                new_ver = int(existing["version"]) + 1
                conn.execute(
                    """
                    UPDATE memory_entries
                    SET version = ?, confidence = ?, epistemic_status = ?, provenance = ?,
                        evidence_hash = ?, verified_by = ?, context_json = ?, expires_at = ?,
                        source = ?, tags_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        new_ver,
                        confidence,
                        ep_val,
                        provenance or source,
                        ev_hash,
                        verified_by,
                        ctx_json,
                        expires_at,
                        source,
                        tags_json,
                        now,
                        row_id,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO memory_history
                        (entry_id, version, action, previous_content, new_content,
                         previous_epistemic_status, new_epistemic_status, reason, actor, changed_at)
                    VALUES (?, ?, 'UPDATE', ?, ?, ?, ?, 'upsert', ?, ?)
                    """,
                    (
                        row_id,
                        new_ver,
                        str(existing["content"]),
                        content,
                        str(existing["epistemic_status"]),
                        ep_val,
                        verified_by or source,
                        now,
                    ),
                )
                self._upsert_vector(conn, row_id, embed_text)
                return row_id
            cur = conn.execute(
                """
                INSERT INTO memory_entries
                    (layer, content_hash, topic, content, source, version, confidence,
                     epistemic_status, provenance, evidence_hash, verified_by,
                     context_json, expires_at, tags_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    layer,
                    digest,
                    topic,
                    content,
                    source,
                    confidence,
                    ep_val,
                    provenance or source,
                    ev_hash,
                    verified_by,
                    ctx_json,
                    expires_at,
                    tags_json,
                    now,
                    now,
                ),
            )
            row_id = int(cur.lastrowid or 0)
            conn.execute(
                """
                INSERT INTO memory_history
                    (entry_id, version, action, previous_content, new_content,
                     previous_epistemic_status, new_epistemic_status, reason, actor, changed_at)
                VALUES (?, 1, 'CREATE', '', ?, '', ?, 'initial_write', ?, ?)
                """,
                (row_id, content, ep_val, verified_by or source, now),
            )
            self._upsert_vector(conn, row_id, embed_text)
            return row_id

    def promote_epistemic_status(
        self,
        entry_id: int,
        new_status: EpistemicStatus,
        *,
        verified_by: str,
        evidence_hash: str = "",
        confidence: float | None = None,
        reason: str = "epistemic_transition",
    ) -> bool:
        """Promotes or demotes a memory entry's epistemic classification with immutable history."""
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, version, content, epistemic_status, confidence, evidence_hash FROM memory_entries WHERE id = ?",
                (entry_id,),
            ).fetchone()
            if not row:
                return False
            new_conf = confidence if confidence is not None else float(row["confidence"])
            if new_status == EpistemicStatus.CONFIRMED_ERROR:
                new_conf = min(new_conf, 0.25)
            elif new_status == EpistemicStatus.VERIFIED_FACT:
                new_conf = max(new_conf, 0.90)
            new_ver = int(row["version"]) + 1
            conn.execute(
                """
                UPDATE memory_entries
                SET epistemic_status = ?, verified_by = ?, evidence_hash = ?,
                    confidence = ?, version = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    new_status.value,
                    verified_by,
                    evidence_hash or str(row["evidence_hash"]),
                    new_conf,
                    new_ver,
                    now,
                    entry_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO memory_history
                    (entry_id, version, action, previous_content, new_content,
                     previous_epistemic_status, new_epistemic_status, reason, actor, changed_at)
                VALUES (?, ?, 'PROMOTE_DEMOTE', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    new_ver,
                    str(row["content"]),
                    str(row["content"]),
                    str(row["epistemic_status"]),
                    new_status.value,
                    reason,
                    verified_by,
                    now,
                ),
            )
            return True

    def get_history(self, entry_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM memory_history WHERE entry_id = ? ORDER BY version ASC, history_id ASC",
                (entry_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def rollback_entry(
        self,
        entry_id: int,
        to_version: int,
        *,
        actor: str = "learning_integrity",
        reason: str = "rollback_invalid_knowledge",
    ) -> bool:
        """Restores a memory entry to an earlier verified version from immutable memory_history."""
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            cur_row = conn.execute(
                "SELECT id, topic, version, content, epistemic_status, tags_json FROM memory_entries WHERE id = ?",
                (entry_id,),
            ).fetchone()
            hist_row = conn.execute(
                "SELECT new_content, new_epistemic_status FROM memory_history WHERE entry_id = ? AND version = ?",
                (entry_id, to_version),
            ).fetchone()
            if not cur_row or not hist_row:
                return False
            restored_content = str(hist_row["new_content"])
            restored_status = str(hist_row["new_epistemic_status"])
            new_ver = int(cur_row["version"]) + 1
            new_digest = hashlib.sha256(f"{cur_row['topic']}::{restored_content}".encode()).hexdigest()
            conn.execute(
                """
                UPDATE memory_entries
                SET content = ?, content_hash = ?, epistemic_status = ?, version = ?, updated_at = ?
                WHERE id = ?
                """,
                (restored_content, new_digest, restored_status, new_ver, now, entry_id),
            )
            conn.execute(
                """
                INSERT INTO memory_history
                    (entry_id, version, action, previous_content, new_content,
                     previous_epistemic_status, new_epistemic_status, reason, actor, changed_at)
                VALUES (?, ?, 'ROLLBACK', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    new_ver,
                    str(cur_row["content"]),
                    restored_content,
                    str(cur_row["epistemic_status"]),
                    restored_status,
                    f"{reason} (to v{to_version})",
                    actor,
                    now,
                ),
            )
            tags = json.loads(str(cur_row["tags_json"] or "[]"))
            self._upsert_vector(conn, entry_id, f"{cur_row['topic']} {restored_content} {' '.join(tags)}")
            return True

    def expire_stale_entries(self, now: datetime | None = None) -> int:
        """Transitions expired memory entries (`expires_at < now`) to SUPERSEDED and logs history."""
        ts = (now or datetime.now(UTC)).isoformat()
        expired_count = 0
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, version, content, epistemic_status, expires_at
                FROM memory_entries
                WHERE expires_at != '' AND expires_at < ? AND epistemic_status != 'SUPERSEDED'
                """,
                (ts,),
            ).fetchall()
            for r in rows:
                eid = int(r["id"])
                new_ver = int(r["version"]) + 1
                conn.execute(
                    "UPDATE memory_entries SET epistemic_status = 'SUPERSEDED', version = ?, updated_at = ? WHERE id = ?",
                    (new_ver, ts, eid),
                )
                conn.execute(
                    """
                    INSERT INTO memory_history
                        (entry_id, version, action, previous_content, new_content,
                         previous_epistemic_status, new_epistemic_status, reason, actor, changed_at)
                    VALUES (?, ?, 'EXPIRE', ?, ?, ?, 'SUPERSEDED', ?, 'freshness_monitor', ?)
                    """,
                    (
                        eid,
                        new_ver,
                        str(r["content"]),
                        str(r["content"]),
                        str(r["epistemic_status"]),
                        f"expired_at={r['expires_at']}",
                        ts,
                    ),
                )
                expired_count += 1
        return expired_count

    def store_verified_strategy(
        self, rule: AdaptiveStrategyRule, *, expires_at: str = ""
    ) -> int:
        """Persists a verified generalizable problem-solving strategy in the `strategy` memory layer."""
        return self.put(
            layer="strategy",
            topic=f"strategy:{rule.strategy_id}",
            content=rule.model_dump_json(),
            source=f"verified_strategy:{rule.verified_by}",
            confidence=0.95,
            epistemic_status=EpistemicStatus.VERIFIED_FACT,
            provenance=f"strategy:{rule.strategy_id}",
            verified_by=rule.verified_by,
            context={
                "finding_prefix": rule.trigger_finding_prefix,
                "stack_tokens": rule.trigger_stack_tokens,
            },
            expires_at=expires_at,
            tags=["strategy", rule.trigger_finding_prefix, *rule.trigger_stack_tokens],
        )

    def load_verified_strategies(self) -> list[AdaptiveStrategyRule]:
        """Loads all active, non-expired, verified strategies across process restarts."""
        self.expire_stale_entries()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT content FROM memory_entries
                WHERE layer = 'strategy' AND epistemic_status = 'VERIFIED_FACT'
                ORDER BY confidence DESC, updated_at DESC
                """
            ).fetchall()
        strategies: list[AdaptiveStrategyRule] = []
        for r in rows:
            try:
                strategies.append(AdaptiveStrategyRule.model_validate_json(str(r["content"])))
            except (ValueError, TypeError):
                # Non-strategy or malformed entry in strategy layer is safely ignored
                strategies = strategies
        return strategies

    def list_verified_by_topic_prefix(
        self,
        topic_prefix: str,
        *,
        layer: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Loads active verified memory rows matching a topic prefix across process restarts."""
        self.expire_stale_entries()
        with self._connect() as conn:
            if layer:
                rows = conn.execute(
                    """
                    SELECT * FROM memory_entries
                    WHERE layer = ? AND topic LIKE ? AND epistemic_status = 'VERIFIED_FACT'
                    ORDER BY confidence DESC, updated_at DESC
                    LIMIT ?
                    """,
                    (layer, f"{topic_prefix}%", limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM memory_entries
                    WHERE topic LIKE ? AND epistemic_status = 'VERIFIED_FACT'
                    ORDER BY confidence DESC, updated_at DESC
                    LIMIT ?
                    """,
                    (f"{topic_prefix}%", limit),
                ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            try:
                item["context"] = json.loads(str(item.get("context_json") or "{}"))
            except (ValueError, TypeError):
                item["context"] = {}
            out.append(item)
        return out

    def search(
        self,
        query: str,
        *,
        layer: str | None = None,
        limit: int = 10,
        mode: str = "hybrid",
        epistemic_statuses: list[str] | None = None,
        verified_only: bool = False,
    ) -> list[dict[str, Any]]:
        safe_q = " ".join(tok for tok in query.replace('"', " ").split() if tok)
        if not safe_q:
            return []

        fts_rows: list[dict[str, Any]] = []
        vec_rows: list[dict[str, Any]] = []

        with self._connect() as conn:
            if mode in {"fts", "hybrid"}:
                try:
                    if layer:
                        rows = conn.execute(
                            """
                            SELECT m.* FROM memory_entries m
                            JOIN memory_fts f ON f.rowid = m.id
                            WHERE memory_fts MATCH ? AND m.layer = ?
                            ORDER BY m.confidence DESC, m.updated_at DESC
                            LIMIT ?
                            """,
                            (safe_q, layer, limit * 2),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            """
                            SELECT m.* FROM memory_entries m
                            JOIN memory_fts f ON f.rowid = m.id
                            WHERE memory_fts MATCH ?
                            ORDER BY m.confidence DESC, m.updated_at DESC
                            LIMIT ?
                            """,
                            (safe_q, limit * 2),
                        ).fetchall()
                    fts_rows = [dict(r) for r in rows]
                except sqlite3.OperationalError:
                    fts_rows = []

            if mode in {"vector", "hybrid"} and self.vec_enabled:
                q_blob = _pack_float32(_local_hash_embedding(safe_q))
                raw_vec = conn.execute(
                    """
                    SELECT entry_id, distance
                    FROM memory_vec
                    WHERE embedding MATCH ?
                    ORDER BY distance
                    LIMIT ?
                    """,
                    (q_blob, limit * 3),
                ).fetchall()
                for vr in raw_vec:
                    if float(vr["distance"]) > 1.20:
                        continue
                    ent = conn.execute(
                        "SELECT * FROM memory_entries WHERE id = ?", (vr["entry_id"],)
                    ).fetchone()
                    if ent and (layer is None or ent["layer"] == layer):
                        item = dict(ent)
                        item["vector_distance"] = round(float(vr["distance"]), 4)
                        vec_rows.append(item)

        # Reciprocal Rank Fusion (RRF) across FTS5 + sqlite-vec results
        scores: dict[int, float] = {}
        by_id: dict[int, dict[str, Any]] = {}
        for rank, row in enumerate(fts_rows, start=1):
            rid = int(row["id"])
            by_id[rid] = row
            scores[rid] = scores.get(rid, 0.0) + 1.0 / (20 + rank)
        for rank, row in enumerate(vec_rows, start=1):
            rid = int(row["id"])
            by_id.setdefault(rid, row)
            if "vector_distance" in row:
                by_id[rid]["vector_distance"] = row["vector_distance"]
            scores[rid] = scores.get(rid, 0.0) + 1.0 / (25 + rank)

        allowed_ep: set[str] | None = None
        if verified_only:
            allowed_ep = {EpistemicStatus.VERIFIED_FACT.value}
        elif epistemic_statuses:
            allowed_ep = {str(s) for s in epistemic_statuses}

        ordered_ids = sorted(scores, key=lambda i: scores[i], reverse=True)
        results = []
        for rid in ordered_ids:
            entry = dict(by_id[rid])
            if allowed_ep is not None and entry.get("epistemic_status", "VERIFIED_FACT") not in allowed_ep:
                continue
            entry["rrf_score"] = round(scores[rid], 5)
            results.append(entry)
            if len(results) >= limit:
                break
        return results

    def recall_for_agent(
        self, agent_id: str, query: str, *, limit: int = 4
    ) -> dict[str, list[dict[str, Any]]]:
        """Retrieves epistemically separated memory buckets BEFORE an agent acts."""
        q = f"{agent_id} {query}".strip()
        return {
            "verified_facts": self.search(
                q, limit=limit, epistemic_statuses=[EpistemicStatus.VERIFIED_FACT.value]
            ),
            "known_errors": self.search(
                q, limit=limit, epistemic_statuses=[EpistemicStatus.CONFIRMED_ERROR.value]
            ),
            "hypotheses": self.search(
                q,
                limit=limit,
                epistemic_statuses=[
                    EpistemicStatus.HYPOTHESIS.value,
                    EpistemicStatus.UNVERIFIED_EXTERNAL.value,
                ],
            ),
        }

    def list_open_errors(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM error_tracking
                WHERE resolution_status != 'RESOLVED'
                ORDER BY recurrence_count DESC, last_seen DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def mark_error_regression_verified(
        self, error_signature: str, regression_test_path: str
    ) -> bool:
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE error_tracking
                SET regression_test = ?, resolution_status = 'RESOLVED', last_seen = ?
                WHERE error_signature = ?
                """,
                (regression_test_path, now, error_signature),
            )
            return cur.rowcount > 0

    def record_reflection(self, record: ReflectionRecord) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO lessons_learned
                    (agent_id, task_id, outcome, error_classification, root_cause,
                     lesson_learned, proposed_improvement, proposed_test_case, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.agent_id,
                    record.task_id,
                    record.outcome,
                    record.error_classification,
                    record.root_cause,
                    record.lesson_learned,
                    record.proposed_improvement,
                    record.proposed_test_case,
                    record.created_at.isoformat(),
                ),
            )
            row_id = int(cur.lastrowid or 0)
        self.put(
            layer="procedural" if record.outcome == "SUCCESS" else "episodic",
            topic=f"reflection:{record.agent_id}:{record.error_classification or 'ok'}",
            content=record.lesson_learned,
            source=f"agent:{record.agent_id}",
            confidence=0.9 if record.outcome == "SUCCESS" else 0.35,
            epistemic_status=(
                EpistemicStatus.VERIFIED_FACT
                if record.outcome == "SUCCESS"
                else EpistemicStatus.CONFIRMED_ERROR
            ),
            provenance=f"task:{record.task_id}",
            verified_by=record.agent_id,
            tags=[record.agent_id, record.outcome],
        )
        if record.outcome != "SUCCESS":
            self.track_error(
                agent_id=record.agent_id,
                error_classification=record.error_classification or "UNCLASSIFIED",
                root_cause=record.root_cause or record.lesson_learned,
                lesson_learned=record.lesson_learned,
                fix_applied=record.proposed_improvement or "",
                regression_test=record.proposed_test_case or "",
                resolution_status=record.resolution_status,
            )
        return row_id

    def track_error(
        self,
        *,
        agent_id: str,
        error_classification: str,
        root_cause: str,
        lesson_learned: str,
        fix_applied: str = "",
        regression_test: str = "",
        resolution_status: str = "OPEN",
    ) -> int:
        """Tracks unique errors and measures recurrence count for V4 Anti-Repeat Error learning."""
        now = datetime.now(UTC).isoformat()
        sig = hashlib.sha256(
            f"{agent_id}::{error_classification}::{root_cause[:120]}".encode()
        ).hexdigest()[:24]
        with self._connect() as conn:
            row = conn.execute(
                "SELECT recurrence_count FROM error_tracking WHERE error_signature = ?", (sig,)
            ).fetchone()
            if row:
                new_count = int(row["recurrence_count"]) + 1
                conn.execute(
                    """
                    UPDATE error_tracking
                    SET recurrence_count = ?, last_seen = ?, fix_applied = COALESCE(NULLIF(?, ''), fix_applied),
                        regression_test = COALESCE(NULLIF(?, ''), regression_test),
                        resolution_status = ?
                    WHERE error_signature = ?
                    """,
                    (new_count, now, fix_applied, regression_test, resolution_status, sig),
                )
                return new_count
            conn.execute(
                """
                INSERT INTO error_tracking
                    (error_signature, agent_id, error_classification, root_cause, lesson_learned,
                     fix_applied, regression_test, resolution_status, recurrence_count, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    sig,
                    agent_id,
                    error_classification,
                    root_cause,
                    lesson_learned,
                    fix_applied,
                    regression_test,
                    resolution_status,
                    now,
                    now,
                ),
            )
            return 1

    def repeat_error_metrics(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute("SELECT recurrence_count, resolution_status FROM error_tracking").fetchall()
        total_unique = len(rows)
        repeated = sum(1 for r in rows if int(r["recurrence_count"]) > 1)
        resolved = sum(1 for r in rows if str(r["resolution_status"]) == "RESOLVED")
        rate = round(repeated / total_unique, 4) if total_unique else 0.0
        return {
            "unique_errors": total_unique,
            "repeated_errors": repeated,
            "resolved_errors": resolved,
            "repeat_error_rate": rate,
        }

    def record_benchmark(self, metrics: BenchmarkMetrics) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO benchmark_runs (run_id, timestamp, target_fixture, metrics_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    metrics.run_id,
                    metrics.timestamp.isoformat(),
                    metrics.target_fixture,
                    metrics.model_dump_json(),
                ),
            )

    def clear_short_term(self) -> int:
        with self._connect() as conn:
            if self.vec_enabled:
                conn.execute(
                    "DELETE FROM memory_vec WHERE entry_id IN "
                    "(SELECT id FROM memory_entries WHERE layer = 'short_term')"
                )
            cur = conn.execute("DELETE FROM memory_entries WHERE layer = 'short_term'")
            return cur.rowcount

    def save_client_artifact(self, engagement_id: str, filename: str, content: str) -> Path:
        """Stores client-specific artifacts isolated from general shared knowledge DB."""
        safe_eng = "".join(c for c in engagement_id if c.isalnum() or c in "._-")
        safe_file = Path(filename).name
        target_dir = self.client_data_dir / safe_eng
        target_dir.mkdir(parents=True, exist_ok=True)
        out_path = target_dir / safe_file
        out_path.write_text(content, encoding="utf-8")
        return out_path

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            counts = {
                row["layer"]: row["cnt"]
                for row in conn.execute(
                    "SELECT layer, COUNT(*) AS cnt FROM memory_entries GROUP BY layer"
                ).fetchall()
            }
            ep_counts = {
                row["epistemic_status"]: row["cnt"]
                for row in conn.execute(
                    "SELECT epistemic_status, COUNT(*) AS cnt FROM memory_entries GROUP BY epistemic_status"
                ).fetchall()
            }
            lessons = conn.execute("SELECT COUNT(*) AS cnt FROM lessons_learned").fetchone()["cnt"]
            benches = conn.execute("SELECT COUNT(*) AS cnt FROM benchmark_runs").fetchone()["cnt"]
            hist_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM memory_history").fetchone()["cnt"]
        return {
            "db_path": str(self.db_path),
            "vec_enabled": self.vec_enabled,
            "layers": counts,
            "epistemic_breakdown": ep_counts,
            "history_entries": hist_cnt,
            "lessons_learned": lessons,
            "benchmark_runs": benches,
        }
