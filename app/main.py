from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import sqlite3
import time
import uuid

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
import httpx
from pydantic import BaseModel, EmailStr

from app.advice import build_actionable_advice
from app.cache import get_cached_scan, set_cached_scan
from app.config import settings
from app.database import get_connection, init_db
from app.logging_config import setup_logging
from app.mailer import send_breach_alert_email, send_verification_email
from app.scanner import scan_email_for_breaches
from app.services.hibp_client import HIBPAuthError, HIBPClient, HIBPRateLimitError
from app.services.password_client import PasswordClient

init_db()

logger = setup_logging()

app = FastAPI(title=settings.app_name)

CACHE_TTL_SECONDS = 86400  # 24 hours
FREE_TIER_MAX_EMAILS = 1
FAMILY_TIER_MAX_EMAILS = 5
STATIC_DIR = Path(__file__).parent / "static"

allowed_origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_and_logging_middleware(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
    start = time.perf_counter()

    response = await call_next(request)

    duration_ms = round((time.perf_counter() - start) * 1000, 2)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    logger.info(
        "http_request",
        extra={
            "request_id": request_id,
            "path": request.url.path,
            "status_code": response.status_code,
            "duration_ms": duration_ms,
        },
    )
    return response


class ScanInput(BaseModel):
    email: EmailStr


class PasswordInput(BaseModel):
    password: str


class WatchEmailInput(BaseModel):
    email: EmailStr
    plan: str = "free"  # "free" | "family"


class VerifyTokenInput(BaseModel):
    token: str


def _ensure_scan_columns() -> None:
    with get_connection() as conn:
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(watched_emails)").fetchall()
        }
        if "last_scanned_at" not in cols:
            conn.execute("ALTER TABLE watched_emails ADD COLUMN last_scanned_at TEXT")
        if "last_breaches_json" not in cols:
            conn.execute("ALTER TABLE watched_emails ADD COLUMN last_breaches_json TEXT")
        if "plan" not in cols:
            conn.execute("ALTER TABLE watched_emails ADD COLUMN plan TEXT DEFAULT 'free'")
        conn.commit()


_ensure_scan_columns()


def _format_breaches_with_advice(raw_breaches: list[dict]) -> list[dict]:
    enriched: list[dict] = []
    for breach in raw_breaches:
        classes = breach.get("data_classes") or breach.get("DataClasses") or []
        enriched.append(
            {
                **breach,
                "actionable_advice": build_actionable_advice(classes),
            }
        )
    return enriched


async def _scan_with_24h_cache(email: str, force_refresh: bool = False) -> tuple[list[dict], bool]:
    normalized = email.strip().lower()
    if not force_refresh:
        cached = get_cached_scan(normalized)
        if cached is not None:
            return cached, True

    matches = await scan_email_for_breaches(normalized)
    raw_list = [m.__dict__ for m in matches]
    set_cached_scan(normalized, raw_list, ttl_seconds=CACHE_TTL_SECONDS)
    return raw_list, False


@app.get("/", include_in_schema=False)
def home():
    index_path = STATIC_DIR / "index.html"
    if index_path.exists():
        return FileResponse(index_path)
    return {"message": "BreachAlert is running"}


@app.get("/breaches/check")
async def check_breaches(email: EmailStr = Query(...)) -> dict:
    normalized = email.strip().lower()
    cached = get_cached_scan(normalized)
    if cached is not None:
        client = HIBPClient()
        mode = "hibp" if client.has_api_key else "xposedornot"
        return {
            "email": normalized,
            "mode": mode,
            "cache_hit": True,
            "breached": len(cached) > 0,
            "breaches": _format_breaches_with_advice(cached),
            "warning": None if client.has_api_key else "Checked via XposedOrNot free analytics API (cached).",
        }

    client = HIBPClient()
    try:
        result = await client.check_email(normalized)
    except HIBPRateLimitError as exc:
        raise HTTPException(
            status_code=429,
            detail=str(exc),
            headers={"Retry-After": str(exc.retry_after_seconds)},
        ) from exc
    except HIBPAuthError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Could not contact breach service") from exc

    breaches_list = result.breaches if isinstance(result.breaches, list) else []
    if result.mode == "live":
        set_cached_scan(normalized, breaches_list, ttl_seconds=CACHE_TTL_SECONDS)

    resolved_mode = "hibp" if client.has_api_key else "xposedornot"
    return {
        "email": result.email,
        "mode": resolved_mode,
        "cache_hit": False,
        "breached": result.breached,
        "breaches": _format_breaches_with_advice(breaches_list),
        "warning": result.warning,
    }


@app.post("/passwords/check")
async def check_password(payload: PasswordInput) -> dict:
    if not payload.password:
        raise HTTPException(status_code=400, detail="Password cannot be empty")

    client = PasswordClient()
    try:
        result = await client.check_password(payload.password)
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Could not contact password breach service") from exc

    return {
        "pwned": result.pwned,
        "count": result.count,
        "prefix": result.prefix,
        "method": "k-anonymity (SHA-1 prefix)",
    }


@app.get("/health/live")
def health_live() -> dict[str, str]:
    return {"status": "alive"}


@app.get("/health/ready")
def health_ready() -> dict[str, str]:
    try:
        with get_connection() as conn:
            conn.execute("SELECT 1").fetchone()
        return {"status": "ready", "database": "ok"}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Database not ready: {exc}") from exc


@app.post("/scan")
async def scan_email(payload: ScanInput) -> dict:
    try:
        raw_list, cache_hit = await _scan_with_24h_cache(payload.email)
    except RuntimeError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Could not contact breach service") from exc

    return {
        "email": payload.email.lower(),
        "cache_hit": cache_hit,
        "found_count": len(raw_list),
        "breaches": _format_breaches_with_advice(raw_list),
    }


@app.post("/watch")
def add_watched_email(payload: WatchEmailInput) -> dict:
    normalized = payload.email.strip().lower()
    plan = payload.plan.strip().lower()
    if plan not in {"free", "family"}:
        raise HTTPException(status_code=400, detail="Plan must be 'free' or 'family'")

    max_allowed = FAMILY_TIER_MAX_EMAILS if plan == "family" else FREE_TIER_MAX_EMAILS
    now_iso = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        row = conn.execute(
            "SELECT email, is_verified, verification_token FROM watched_emails WHERE email = ?",
            (normalized,),
        ).fetchone()

        if row:
            if bool(row["is_verified"]):
                return {
                    "email": row["email"],
                    "status": "verified",
                    "message": "Email is already verified and active.",
                }
            send_verification_email(row["email"], row["verification_token"])
            response = {
                "email": row["email"],
                "status": "pending_verification",
                "message": "Confirm your subscription before monitoring begins.",
            }
            if settings.env.lower() == "development":
                response["dev_verification_token"] = row["verification_token"]
            return response

        plan_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM watched_emails WHERE COALESCE(plan, 'free') = ?",
            (plan,),
        ).fetchone()["cnt"]
        if plan_count >= max_allowed:
            raise HTTPException(
                status_code=403,
                detail=f"{plan.capitalize()} plan allows up to {max_allowed} monitored email(s).",
            )

        token = secrets.token_urlsafe(24)
        try:
            conn.execute(
                """
                INSERT INTO watched_emails (email, is_verified, verification_token, created_at, plan)
                VALUES (?, 0, ?, ?, ?)
                """,
                (normalized, token, now_iso, plan),
            )
            conn.commit()
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="Email already exists") from exc

    send_verification_email(normalized, token)
    response = {
        "email": normalized,
        "plan": plan,
        "status": "pending_verification",
        "message": "Verification link sent. Confirm your subscription to activate monitoring.",
    }
    if settings.env.lower() == "development":
        response["dev_verification_token"] = token
    return response


@app.post("/watch/verify")
def verify_watched_email(payload: VerifyTokenInput) -> dict:
    clean_token = payload.token.strip()
    now_iso = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, email FROM watched_emails WHERE verification_token = ?",
            (clean_token,),
        ).fetchone()

        if not row:
            raise HTTPException(status_code=404, detail="Invalid or already-used verification token")

        conn.execute(
            """
            UPDATE watched_emails
            SET is_verified = 1, verification_token = NULL, verified_at = ?
            WHERE id = ?
            """,
            (now_iso, row["id"]),
        )
        conn.commit()

    return {
        "email": row["email"],
        "status": "verified",
        "message": "Subscription confirmed. Active breach monitoring is now enabled.",
    }


@app.post("/scan/watched/{email}")
async def scan_verified_watched_email(email: EmailStr) -> dict:
    normalized = email.strip().lower()
    now_iso = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, email, is_verified FROM watched_emails WHERE email = ?",
            (normalized,),
        ).fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="Email is not on the watch list")

    if not bool(row["is_verified"]):
        raise HTTPException(
            status_code=403,
            detail="Email ownership is not verified yet. Confirm subscription first.",
        )

    try:
        raw_list, cache_hit = await _scan_with_24h_cache(normalized)
    except RuntimeError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Could not contact breach service") from exc

    with get_connection() as conn:
        conn.execute(
            """
            UPDATE watched_emails
            SET last_scanned_at = ?, last_breaches_json = ?
            WHERE id = ?
            """,
            (now_iso, json.dumps(raw_list), row["id"]),
        )
        conn.commit()

    return {
        "email": normalized,
        "status": "verified",
        "cache_hit": cache_hit,
        "last_scanned_at": now_iso,
        "found_count": len(raw_list),
        "breaches": _format_breaches_with_advice(raw_list),
    }


@app.post("/scans/scheduled/run")
async def run_scheduled_scans() -> dict:
    now_iso = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, email, COALESCE(plan, 'free') AS plan
            FROM watched_emails
            WHERE is_verified = 1 AND COALESCE(plan, 'free') = 'family'
            ORDER BY id ASC
            """
        ).fetchall()

    results: list[dict] = []
    for row in rows:
        email = row["email"]
        plan = row["plan"]
        try:
            raw_list, cache_hit = await _scan_with_24h_cache(email)
            with get_connection() as conn:
                conn.execute(
                    """
                    UPDATE watched_emails
                    SET last_scanned_at = ?, last_breaches_json = ?
                    WHERE id = ?
                    """,
                    (now_iso, json.dumps(raw_list), row["id"]),
                )
                conn.commit()
            if raw_list:
                send_breach_alert_email(email, raw_list, plan=plan)
            results.append(
                {
                    "email": email,
                    "plan": plan,
                    "cache_hit": cache_hit,
                    "found_count": len(raw_list),
                    "breaches": _format_breaches_with_advice(raw_list),
                }
            )
        except Exception as exc:
            results.append({"email": email, "error": str(exc)})

    return {
        "ran_at": now_iso,
        "scanned_verified_count": len(results),
        "results": results,
    }


@app.get("/dashboard")
def get_dashboard() -> dict:
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT email, plan, is_verified, verification_token, created_at, verified_at, last_scanned_at, last_breaches_json
            FROM watched_emails
            ORDER BY id DESC
            """
        ).fetchall()

    items: list[dict] = []
    for row in rows:
        stored_breaches = json.loads(row["last_breaches_json"]) if row["last_breaches_json"] else []
        items.append(
            {
                "email": row["email"],
                "plan": row["plan"] or "free",
                "is_verified": bool(row["is_verified"]),
                "dev_verification_token": (
                    row["verification_token"] if settings.env.lower() == "development" else None
                ),
                "created_at": row["created_at"],
                "verified_at": row["verified_at"],
                "last_scanned_at": row["last_scanned_at"],
                "found_count": len(stored_breaches),
                "breaches": _format_breaches_with_advice(stored_breaches),
            }
        )

    return {
        "total_watched": len(items),
        "items": items,
    }


@app.get("/ui", response_class=HTMLResponse)
def dashboard_ui() -> str:
    return """
    <!doctype html>
    <html>
    <head>
      <meta charset="utf-8" />
      <title>BreachAlert Dashboard</title>
      <style>
        body { font-family: Arial, sans-serif; max-width: 820px; margin: 32px auto; padding: 0 16px; background: #0f172a; color: #e2e8f0; }
        .card { background: #1e293b; border-radius: 10px; padding: 16px; margin-bottom: 16px; }
        input, select, button { padding: 8px 12px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #fff; }
        button { background: #2563eb; border: none; cursor: pointer; }
        .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 12px; background: #334155; margin-right: 6px; }
        .ok { background: #15803d; }
        .warn { background: #b45309; }
      </style>
    </head>
    <body>
      <h1>BreachAlert Monitoring Dashboard</h1>
      <div class="card">
        <h3>Add & Verify Monitored Email</h3>
        <input id="emailInput" type="email" placeholder="name@example.com" />
        <select id="planInput">
          <option value="free">Free (1 email)</option>
          <option value="family">Family (5 emails)</option>
        </select>
        <button onclick="addWatch()">Add Email</button>
        <div id="watchMsg" style="margin-top:10px;"></div>
      </div>
      <div class="card">
        <button onclick="runScheduled()">Run Scheduled Scan</button>
        <button onclick="loadDashboard()">Refresh Dashboard</button>
      </div>
      <div id="list"></div>
      <script>
        async function addWatch() {
          const email = document.getElementById('emailInput').value;
          const plan = document.getElementById('planInput').value;
          const res = await fetch('/watch', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({email, plan})
          });
          const data = await res.json();
          if (data.dev_verification_token) {
            document.getElementById('watchMsg').innerHTML =
              `Token: <code>${data.dev_verification_token}</code> <button onclick="verifyToken('${data.dev_verification_token}')">Confirm Ownership</button>`;
          } else {
            document.getElementById('watchMsg').textContent = data.detail || data.message;
          }
          loadDashboard();
        }
        async function verifyToken(token) {
          await fetch('/watch/verify', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({token})
          });
          document.getElementById('watchMsg').textContent = 'Subscription confirmed!';
          loadDashboard();
        }
        async function scanEmail(email) {
          await fetch('/scan/watched/' + encodeURIComponent(email), {method: 'POST'});
          loadDashboard();
        }
        async function runScheduled() {
          await fetch('/scans/scheduled/run', {method: 'POST'});
          loadDashboard();
        }
        async function loadDashboard() {
          const res = await fetch('/dashboard');
          const data = await res.json();
          const el = document.getElementById('list');
          el.innerHTML = data.items.map(item => `
            <div class="card">
              <div><strong>${item.email}</strong>
                <span class="badge ${item.is_verified ? 'ok' : 'warn'}">${item.is_verified ? 'Verified' : 'Pending'}</span>
                <span class="badge">${item.plan}</span>
              </div>
              <p>Breaches found: <strong>${item.found_count}</strong> | Last scan: ${item.last_scanned_at || 'Never'}</p>
              ${item.is_verified
                ? `<button onclick="scanEmail('${item.email}')">Scan Now</button>`
                : (item.dev_verification_token
                    ? `<button onclick="verifyToken('${item.dev_verification_token}')">Confirm Subscription</button>`
                    : `<span>Verification sent via email</span>`)}
              ${item.breaches.map(b => `
                <div style="margin-top:10px;padding-top:10px;border-top:1px solid #334155;">
                  <div><strong>${b.title}</strong> (${b.breach_date})</div>
                  <div>Exposed: ${b.data_classes.join(', ')}</div>
                  <ul>${b.actionable_advice.map(a => `<li>${a}</li>`).join('')}</ul>
                </div>
              `).join('')}
            </div>
          `).join('');
        }
        loadDashboard();
      </script>
    </body>
    </html>
    """