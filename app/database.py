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