"""SQLite persistence layer surviving Fly.io Sprite sleeps and restarts."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class NorthstarStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS notes (
                    id TEXT PRIMARY KEY,
                    content TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'user',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS actions (
                    id TEXT PRIMARY KEY,
                    note_id TEXT,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    category TEXT NOT NULL,
                    energy TEXT NOT NULL,
                    urgency TEXT NOT NULL,
                    estimate TEXT NOT NULL,
                    due_hint TEXT NOT NULL DEFAULT '',
                    labels_json TEXT NOT NULL,
                    risk_flags_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    gateway_url TEXT NOT NULL DEFAULT '',
                    last_result_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (note_id) REFERENCES notes(id)
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id TEXT PRIMARY KEY,
                    action_id TEXT,
                    event_type TEXT NOT NULL,
                    connector TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    gateway_url TEXT NOT NULL,
                    policy_verdict TEXT NOT NULL,
                    policy_rule TEXT,
                    http_status INTEGER,
                    latency_ms REAL,
                    mode TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def create_note_with_actions(self, content: str, cards: List[Dict[str, Any]], repo: str, gateway_url_builder) -> Dict[str, Any]:
        note_id = f"note_{uuid.uuid4().hex[:10]}"
        now = utc_now()
        created_actions: List[Dict[str, Any]] = []

        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO notes (id, content, source, created_at) VALUES (?, ?, 'user', ?)",
                (note_id, content, now),
            )
            for card in cards:
                action_id = f"act_{uuid.uuid4().hex[:10]}"
                owner, name = repo.split("/", 1)
                target_path = f"/repos/{owner}/{name}/issues"
                gateway_url = gateway_url_builder(target_path)
                conn.execute(
                    """
                    INSERT INTO actions (
                        id, note_id, title, body, repo, category, energy, urgency, estimate,
                        due_hint, labels_json, risk_flags_json, status, target_path, gateway_url,
                        last_result_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'inbox', ?, ?, NULL, ?, ?)
                    """,
                    (
                        action_id,
                        note_id,
                        card["title"],
                        card["suggested_issue_body"],
                        repo,
                        card["category"],
                        card["energy"],
                        card["urgency"],
                        card["estimate"],
                        card.get("due_hint", ""),
                        json.dumps(card.get("labels", []), ensure_ascii=False),
                        json.dumps(card.get("risk_flags", []), ensure_ascii=False),
                        target_path,
                        gateway_url,
                        now,
                        now,
                    ),
                )
                row = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
                created_actions.append(self._row_to_action(row))

        return {"note_id": note_id, "created_at": now, "actions": created_actions}

    def list_actions(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM actions WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM actions ORDER BY created_at DESC").fetchall()
        return [self._row_to_action(r) for r in rows]

    def get_action(self, action_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
        return self._row_to_action(row) if row else None

    def update_action(
        self,
        action_id: str,
        *,
        status: Optional[str] = None,
        title: Optional[str] = None,
        body: Optional[str] = None,
        repo: Optional[str] = None,
        labels: Optional[List[str]] = None,
        target_path: Optional[str] = None,
        gateway_url: Optional[str] = None,
        last_result: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        existing = self.get_action(action_id)
        if not existing:
            return None
        now = utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE actions
                SET status = ?, title = ?, body = ?, repo = ?, labels_json = ?,
                    target_path = ?, gateway_url = ?, last_result_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    status if status is not None else existing["status"],
                    title if title is not None else existing["title"],
                    body if body is not None else existing["body"],
                    repo if repo is not None else existing["repo"],
                    json.dumps(labels if labels is not None else existing["labels"], ensure_ascii=False),
                    target_path if target_path is not None else existing["target_path"],
                    gateway_url if gateway_url is not None else existing["gateway_url"],
                    json.dumps(last_result, ensure_ascii=False)
                    if last_result is not None
                    else (json.dumps(existing["last_result"], ensure_ascii=False) if existing["last_result"] is not None else None),
                    now,
                    action_id,
                ),
            )
            row = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
        return self._row_to_action(row)

    def add_audit(
        self,
        *,
        action_id: Optional[str],
        event_type: str,
        connector: str,
        method: str,
        path: str,
        gateway_url: str,
        policy_verdict: str,
        policy_rule: Optional[str],
        http_status: Optional[int],
        latency_ms: Optional[float],
        mode: str,
        detail: str,
    ) -> Dict[str, Any]:
        audit_id = f"aud_{uuid.uuid4().hex[:10]}"
        now = utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (
                    id, action_id, event_type, connector, method, path, gateway_url,
                    policy_verdict, policy_rule, http_status, latency_ms, mode, detail, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    action_id,
                    event_type,
                    connector,
                    method,
                    path,
                    gateway_url,
                    policy_verdict,
                    policy_rule,
                    http_status,
                    latency_ms,
                    mode,
                    detail[:2000],
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM audit_log WHERE id = ?", (audit_id,)).fetchone()
        return dict(row)

    def list_audit(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()
        return [dict(r) for r in rows]

    def reset_demo_data(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript("DELETE FROM audit_log; DELETE FROM actions; DELETE FROM notes;")

    def stats(self) -> Dict[str, int]:
        with self._lock, self._connect() as conn:
            notes = conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
            rows = conn.execute("SELECT status, COUNT(*) AS c FROM actions GROUP BY status").fetchall()
            audits = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
            blocked = conn.execute("SELECT COUNT(*) FROM audit_log WHERE policy_verdict = 'blocked'").fetchone()[0]
        by_status = {r["status"]: r["c"] for r in rows}
        return {
            "notes": notes,
            "total_actions": sum(by_status.values()),
            "inbox": by_status.get("inbox", 0),
            "prepared": by_status.get("prepared", 0),
            "sent": by_status.get("sent", 0),
            "dismissed": by_status.get("dismissed", 0),
            "blocked_attempts": blocked,
            "audit_events": audits,
        }

    @staticmethod
    def _row_to_action(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": row["id"],
            "note_id": row["note_id"],
            "title": row["title"],
            "body": row["body"],
            "repo": row["repo"],
            "category": row["category"],
            "energy": row["energy"],
            "urgency": row["urgency"],
            "estimate": row["estimate"],
            "due_hint": row["due_hint"],
            "labels": json.loads(row["labels_json"]),
            "risk_flags": json.loads(row["risk_flags_json"]),
            "status": row["status"],
            "target_path": row["target_path"],
            "gateway_url": row["gateway_url"],
            "last_result": json.loads(row["last_result_json"]) if row["last_result_json"] else None,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
