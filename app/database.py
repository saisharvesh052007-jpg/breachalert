from pathlib import Path
import sqlite3

DB_PATH = Path("breachalert.db")


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS watched_emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                is_verified INTEGER NOT NULL DEFAULT 0,
                verification_token TEXT UNIQUE,
                created_at TEXT NOT NULL,
                verified_at TEXT
            )
            """
        )
        conn.commit()