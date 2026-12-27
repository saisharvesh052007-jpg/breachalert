from __future__ import annotations

import json
import sqlite3
from typing import Any


def ensure_breaches_json_column(
    conn: sqlite3.Connection,
    table_name: str = "watches",
) -> None:
    """Safely add breaches_json to an existing SQLite table if missing."""
    cols = [row[1] for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()]
    if cols and "breaches_json" not in cols:
        conn.execute(
            f"ALTER TABLE {table_name} ADD COLUMN breaches_json TEXT NOT NULL DEFAULT '[]'"
        )
        conn.commit()


def save_scan_breaches(
    conn: sqlite3.Connection,
    email: str,
    breach_count: int,
    breaches: list[dict[str, Any]],
    last_scanned_at: str,
    table_name: str = "watches",
) -> None:
    """Persist breach count, scan timestamp, and serialized breach timeline JSON."""
    ensure_breaches_json_column(conn, table_name=table_name)
    cols = {row[1] for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}
    count_col = "found_count" if "found_count" in cols else "breach_count"
    time_col = "last_checked_at" if "last_checked_at" in cols else "last_scanned_at"

    payload = json.dumps(breaches)
    conn.execute(
        f"""
        UPDATE {table_name}
        SET {count_col} = ?, {time_col} = ?, breaches_json = ?
        WHERE lower(email) = lower(?)
        """,
        (breach_count, last_scanned_at, payload, email.strip()),
    )
    conn.commit()


def get_stored_breaches_json(
    conn: sqlite3.Connection,
    email: str,
    table_name: str = "watches",
) -> str:
    """Fetch stored breaches_json string for an email, defaulting to '[]'."""
    ensure_breaches_json_column(conn, table_name=table_name)
    row = conn.execute(
        f"SELECT breaches_json FROM {table_name} WHERE lower(email) = lower(?)",
        (email.strip(),),
    ).fetchone()
    if not row or not row[0]:
        return "[]"
    return str(row[0])


def find_new_breaches(
    previous_breaches: list[dict[str, Any]],
    current_breaches: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return only breaches not already seen (deduplicated by name + breach_date)."""
    seen = {
        f"{str(b.get('name', '')).strip().lower()}|{str(b.get('breach_date', '')).strip().lower()}"
        for b in previous_breaches
    }
    return [
        b
        for b in current_breaches
        if f"{str(b.get('name', '')).strip().lower()}|{str(b.get('breach_date', '')).strip().lower()}" not in seen
    ]

def ensure_v11_columns(conn: sqlite3.Connection) -> None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(watches)").fetchall()}
    additions = {
        "phone_e164": "TEXT",
        "sms_enabled": "INTEGER DEFAULT 0",
        "last_scanned_at": "TEXT",
    }
    for col, ddl in additions.items():
        if col not in cols:
            conn.execute(f"ALTER TABLE watches ADD COLUMN {col} {ddl}")
    conn.commit()

def set_watch_sms(db_path: str, email: str, phone_e164: str | None, sms_enabled: bool) -> None:
    with sqlite3.connect(db_path) as conn:
        ensure_v11_columns(conn)
        conn.execute(
            "UPDATE watches SET phone_e164 = ?, sms_enabled = ? WHERE lower(email) = lower(?)",
            (phone_e164, 1 if sms_enabled else 0, email),
        )
        conn.commit()

def mark_watch_scanned(db_path: str, email: str, timestamp: str) -> None:
    with sqlite3.connect(db_path) as conn:
        ensure_v11_columns(conn)
        conn.execute(
            "UPDATE watches SET last_scanned_at = ? WHERE lower(email) = lower(?)",
            (timestamp, email),
        )
        conn.commit()

def list_verified_watches(db_path: str, plan: str | None = None) -> list[dict]:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "watches" not in tables:
            return []
        ensure_v11_columns(conn)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(watches)").fetchall()}
        where = []
        params = []
        if "verified" in cols:
            where.append("COALESCE(verified, 0) = 1")
        if plan and "plan" in cols:
            where.append("lower(COALESCE(plan, '')) = lower(?)")
            params.append(plan)
        sql = "SELECT * FROM watches" + (" WHERE " + " AND ".join(where) if where else "")
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]
