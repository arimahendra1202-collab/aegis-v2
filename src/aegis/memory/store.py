"""5-Layer SQLite Persistent Memory Engine with Client Tenant Isolation."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis.models import BenchmarkMetrics, ReflectionRecord

VALID_LAYERS = frozenset({"short_term", "long_term", "episodic", "semantic", "procedural"})


class AegisMemoryStore:
    """Stores short-term, long-term, episodic, semantic, and procedural memory in SQLite WAL.
    Client engagement data is strictly segregated into per-engagement directories."""

    def __init__(self, db_path: Path | None = None, client_data_dir: Path | None = None) -> None:
        base = Path.cwd().resolve()
        self.db_path = db_path or (base / "data" / "aegis.db")
        self.client_data_dir = client_data_dir or (base / "data" / "client_data")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS memory_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    layer TEXT NOT NULL CHECK(layer IN ('short_term','long_term','episodic','semantic','procedural')),
                    content_hash TEXT NOT NULL,
                    topic TEXT NOT NULL,
                    content TEXT NOT NULL,
                    source TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    confidence REAL NOT NULL DEFAULT 0.8,
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(layer, content_hash)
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
                """
            )

    def put(
        self,
        layer: str,
        topic: str,
        content: str,
        source: str,
        *,
        confidence: float = 0.85,
        tags: list[str] | None = None,
    ) -> int:
        if layer not in VALID_LAYERS:
            raise ValueError(f"Invalid memory layer: {layer!r}")
        now = datetime.now(UTC).isoformat()
        digest = hashlib.sha256(f"{topic}::{content}".encode()).hexdigest()
        tags_json = json.dumps(tags or [], ensure_ascii=False)
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT id, version FROM memory_entries WHERE layer = ? AND content_hash = ?",
                (layer, digest),
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE memory_entries
                    SET version = ?, confidence = ?, source = ?, tags_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (existing["version"] + 1, confidence, source, tags_json, now, existing["id"]),
                )
                return int(existing["id"])
            cur = conn.execute(
                """
                INSERT INTO memory_entries
                    (layer, content_hash, topic, content, source, version, confidence, tags_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                """,
                (layer, digest, topic, content, source, confidence, tags_json, now, now),
            )
            return int(cur.lastrowid or 0)

    def search(
        self, query: str, *, layer: str | None = None, limit: int = 10
    ) -> list[dict[str, Any]]:
        safe_q = " ".join(tok for tok in query.replace('"', " ").split() if tok)
        if not safe_q:
            return []
        with self._connect() as conn:
            if layer:
                rows = conn.execute(
                    """
                    SELECT m.* FROM memory_entries m
                    JOIN memory_fts f ON f.rowid = m.id
                    WHERE memory_fts MATCH ? AND m.layer = ?
                    ORDER BY m.confidence DESC, m.updated_at DESC
                    LIMIT ?
                    """,
                    (safe_q, layer, limit),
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
                    (safe_q, limit),
                ).fetchall()
        return [dict(r) for r in rows]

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
            confidence=0.9,
            tags=[record.agent_id, record.outcome],
        )
        return row_id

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
            lessons = conn.execute("SELECT COUNT(*) AS cnt FROM lessons_learned").fetchone()["cnt"]
            benches = conn.execute("SELECT COUNT(*) AS cnt FROM benchmark_runs").fetchone()["cnt"]
        return {
            "db_path": str(self.db_path),
            "layers": counts,
            "lessons_learned": lessons,
            "benchmark_runs": benches,
        }
