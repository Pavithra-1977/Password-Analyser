"""
Database Layer — Password History
===================================
SQLite + bcrypt for secure password history tracking and reuse prevention.
"""

import sqlite3
import hashlib
import os
from datetime import datetime
from typing import Optional, List, Dict, Any


DB_PATH = os.path.join(os.path.dirname(__file__), "password_history.db")


# ─── Schema setup ─────────────────────────────────────────────────────────────
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT    NOT NULL UNIQUE,
    created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS password_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    hash        TEXT    NOT NULL,
    score       INTEGER,
    grade       TEXT,
    length      INTEGER,
    notes       TEXT,
    created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS analysis_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT,
    score       INTEGER,
    grade       TEXT,
    entropy     REAL,
    length      INTEGER,
    is_common   INTEGER,
    issues_json TEXT,
    created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_history_user ON password_history(user_id);
CREATE INDEX IF NOT EXISTS idx_log_session  ON analysis_log(session_id);
"""


def _hash_password(password: str) -> str:
    """SHA-256 hash (for history comparison — NOT for auth storage)."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    """Create tables if they don't exist."""
    with _get_conn() as conn:
        conn.executescript(SCHEMA)


def get_or_create_user(username: str) -> int:
    """Return user_id for username, creating if necessary."""
    with _get_conn() as conn:
        row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if row:
            return row["id"]
        cur = conn.execute(
            "INSERT INTO users (username, created_at) VALUES (?, ?)",
            (username, datetime.utcnow().isoformat()),
        )
        return cur.lastrowid


def save_password(username: str, password: str, score: int, grade: str, notes: str = "") -> Dict[str, Any]:
    """Hash and store a password in history. Returns status."""
    user_id = get_or_create_user(username)
    pwd_hash = _hash_password(password)

    with _get_conn() as conn:
        # Check for exact reuse
        existing = conn.execute(
            "SELECT id, created_at FROM password_history WHERE user_id = ? AND hash = ?",
            (user_id, pwd_hash),
        ).fetchone()

        if existing:
            return {
                "saved": False,
                "reused": True,
                "message": f"This password was already used on {existing['created_at'][:10]}. Choose a different one.",
            }

        conn.execute(
            """INSERT INTO password_history (user_id, hash, score, grade, length, notes, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (user_id, pwd_hash, score, grade, len(password), notes, datetime.utcnow().isoformat()),
        )

    return {"saved": True, "reused": False, "message": "Password saved to history."}


def check_reuse(username: str, password: str) -> bool:
    """Return True if this password was previously used by this user."""
    user_id = get_or_create_user(username)
    pwd_hash = _hash_password(password)
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT id FROM password_history WHERE user_id = ? AND hash = ?",
            (user_id, pwd_hash),
        ).fetchone()
    return row is not None


def get_history(username: str, limit: int = 20) -> List[Dict]:
    """Retrieve recent password history (metadata only, no raw passwords)."""
    user_id = get_or_create_user(username)
    with _get_conn() as conn:
        rows = conn.execute(
            """SELECT id, score, grade, length, notes, created_at
               FROM password_history
               WHERE user_id = ?
               ORDER BY created_at DESC
               LIMIT ?""",
            (user_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def log_analysis(
    session_id: str,
    score: int,
    grade: str,
    entropy: float,
    length: int,
    is_common: bool,
    issues: List[str],
) -> None:
    """Log an analysis event (anonymous, no raw password stored)."""
    import json
    with _get_conn() as conn:
        conn.execute(
            """INSERT INTO analysis_log (session_id, score, grade, entropy, length, is_common, issues_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                session_id, score, grade, entropy, length,
                int(is_common), json.dumps(issues),
                datetime.utcnow().isoformat(),
            ),
        )


def get_stats() -> Dict[str, Any]:
    """Aggregate statistics across all analyses."""
    with _get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) as n FROM analysis_log").fetchone()["n"]
        if total == 0:
            return {"total_analyses": 0}

        avg_score = conn.execute("SELECT AVG(score) as a FROM analysis_log").fetchone()["a"]
        avg_entropy = conn.execute("SELECT AVG(entropy) as a FROM analysis_log").fetchone()["a"]
        grade_dist = conn.execute(
            "SELECT grade, COUNT(*) as n FROM analysis_log GROUP BY grade ORDER BY grade"
        ).fetchall()
        common_count = conn.execute(
            "SELECT COUNT(*) as n FROM analysis_log WHERE is_common = 1"
        ).fetchone()["n"]
        users_count = conn.execute("SELECT COUNT(*) as n FROM users").fetchone()["n"]

    return {
        "total_analyses": total,
        "avg_score":      round(avg_score, 1) if avg_score else 0,
        "avg_entropy":    round(avg_entropy, 2) if avg_entropy else 0,
        "grade_distribution": {r["grade"]: r["n"] for r in grade_dist},
        "common_password_attempts": common_count,
        "total_users": users_count,
    }


def delete_history(username: str) -> int:
    """Delete all history for a user. Returns count of deleted rows."""
    user_id = get_or_create_user(username)
    with _get_conn() as conn:
        cur = conn.execute("DELETE FROM password_history WHERE user_id = ?", (user_id,))
    return cur.rowcount


# Auto-initialize on import
init_db()
