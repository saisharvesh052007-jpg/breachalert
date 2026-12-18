from datetime import datetime, timedelta, timezone
import hashlib
import json
from app.config import settings
from app.database import get_connection


def _init_cache_table() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_cache (
                cache_key TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


_init_cache_table()


def _make_cache_key(email: str) -> str:
    # Hash normalized email so raw PII isn't sitting as plain text in cache keys
    digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    return f"breachalert:scan:v1:{digest}"


def _try_redis_client():
    if not getattr(settings, "redis_url", ""):
        return None
    try:
        import redis

        client = redis.Redis.from_url(settings.redis_url, decode_responses=True, socket_timeout=0.5)
        client.ping()
        return client
    except Exception:
        return None


def get_cached_scan(email: str) -> list[dict] | None:
    key = _make_cache_key(email)
    now = datetime.now(timezone.utc)

    client = _try_redis_client()
    if client is not None:
        raw = client.get(key)
        if raw:
            return json.loads(raw)

    with get_connection() as conn:
        row = conn.execute(
            "SELECT payload_json, expires_at FROM scan_cache WHERE cache_key = ?",
            (key,),
        ).fetchone()
        if not row:
            return None
        expires_at = datetime.fromisoformat(row["expires_at"])
        if expires_at <= now:
            conn.execute("DELETE FROM scan_cache WHERE cache_key = ?", (key,))
            conn.commit()
            return None
        return json.loads(row["payload_json"])


def set_cached_scan(email: str, breaches: list[dict], ttl_seconds: int = 86400) -> None:
    key = _make_cache_key(email)
    serialized = json.dumps(breaches)

    client = _try_redis_client()
    if client is not None:
        client.setex(key, ttl_seconds, serialized)
        return

    expires_iso = (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO scan_cache (cache_key, payload_json, expires_at)
            VALUES (?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
                payload_json = excluded.payload_json,
                expires_at = excluded.expires_at
            """,
            (key, serialized, expires_iso),
        )
        conn.commit()