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
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>BreachAlert Dashboard</title>
  <style>
    :root {
      --bg: #0b1120; --card: #111827; --border: #1f2937; --text: #f3f4f6;
      --muted: #9ca3af; --primary: #3b82f6; --primary-hover: #2563eb;
      --ok-bg: rgba(16,185,129,0.16); --ok-fg: #34d399;
      --fam-bg: rgba(59,130,246,0.22); --fam-fg: #93c5fd;
      --free-bg: rgba(148,163,184,0.18); --free-fg: #cbd5e1;
      --warn-bg: rgba(245,158,11,0.16); --warn-fg: #fbbf24;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg); color: var(--text);
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      padding: 32px 16px; line-height: 1.5;
    }
    .wrap { max-width: 900px; margin: 0 auto; display: flex; flex-direction: column; gap: 18px; }
    .top { display: flex; justify-content: space-between; align-items: center; padding-bottom: 12px; border-bottom: 1px solid var(--border); }
    .top a { color: var(--muted); text-decoration: none; font-size: 14px; }
    .top a:hover { color: var(--text); }
    .panel { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }
    .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    input, select {
      background: #0f172a; color: var(--text); border: 1px solid #334155;
      border-radius: 8px; padding: 10px 12px; font-size: 14px;
    }
    input { flex: 1; min-width: 220px; }
    button {
      background: var(--primary); color: #fff; border: 0; border-radius: 8px;
      padding: 10px 16px; font-size: 14px; font-weight: 500; cursor: pointer;
    }
    button:hover { background: var(--primary-hover); }
    .msg { margin-top: 10px; font-size: 13px; color: var(--ok-fg); }
    .card {
      background: var(--card); border: 1px solid var(--border); border-radius: 12px;
      padding: 18px 20px; display: flex; justify-content: space-between;
      align-items: center; flex-wrap: wrap; gap: 12px;
    }
    .meta { color: var(--muted); font-size: 13px; margin-top: 6px; }
    .badges { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .badge { padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
    .ok { background: var(--ok-bg); color: var(--ok-fg); }
    .warn { background: var(--warn-bg); color: var(--warn-fg); }
    .plan-family { background: var(--fam-bg); color: var(--fam-fg); }
    .plan-free { background: var(--free-bg); color: var(--free-fg); }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top">
      <h1>BreachAlert Dashboard</h1>
      <a href="/">Quick Check</a>
    </div>
    <div class="panel">
      <div class="row">
        <input id="watchEmail" type="email" placeholder="you@example.com" />
        <select id="watchPlan">
          <option value="free">Free (1 email)</option>
          <option value="family">Family (5 emails)</option>
        </select>
        <button type="button" onclick="addWatch()">Add Email</button>
      </div>
      <div id="watchMsg" class="msg"></div>
    </div>
    <div class="panel row">
      <button type="button" onclick="runScheduled()">Run Scheduled Scan</button>
      <button type="button" onclick="loadDashboard()">Refresh Dashboard</button>
    </div>
    <div id="list" class="wrap" style="padding:0;"></div>
  </div>
  <script>
    function fmtTime(val) {
      if (!val) return "Pending";
      const d = new Date(val);
      return Number.isNaN(d.getTime()) ? String(val) : d.toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" });
    }
    function esc(v) {
      return String(v ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
    }
    async function loadDashboard() {
      const res = await fetch("/dashboard");
      if (!res.ok) return;
      const data = await res.json();
      const el = document.getElementById("list");
      const items = data.items || [];
      el.innerHTML = items.map(item => {
        const plan = String(item.plan || "free").toLowerCase();
        const planCls = plan === "family" ? "plan-family" : "plan-free";
        const planLabel = plan === "family" ? "Family" : "Free";
        const verCls = item.is_verified ? "ok" : "warn";
        const verLabel = item.is_verified ? "Verified" : "Unverified";
        const count = item.found_count ?? 0;
        const scanned = fmtTime(item.last_checked_at || item.last_scan);
        return `
          <div class="card">
            <div>
              <div class="badges">
                <strong>${esc(item.email)}</strong>
                <span class="badge ${verCls}">${verLabel}</span>
                <span class="badge ${planCls}">${planLabel}</span>
              </div>
              <div class="meta">Breaches found: <strong>${count}</strong> &middot; Last scan: ${esc(scanned)}</div>
            </div>
            <button type="button" onclick="scanEmail('${encodeURIComponent(item.email)}')">Scan Now</button>
          </div>`;
      }).join("");
    }
    async function addWatch() {
      const email = document.getElementById("watchEmail").value.trim();
      const plan = document.getElementById("watchPlan").value;
      if (!email) return;
      let res = await fetch("/watches", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, plan })
      });
      if (res.status === 404) {
        res = await fetch("/watch", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, plan })
        });
      }
      const out = await res.json().catch(() => ({}));
      const msgEl = document.getElementById("watchMsg");
      msgEl.style.color = res.ok ? "var(--ok-fg)" : "#f87171";
      msgEl.textContent = res.ok
        ? (out.message || "Subscription confirmed!")
        : (out.detail || `Request failed (${res.status})`);
      loadDashboard();
    }
    async function scanEmail(encEmail) {
      const email = decodeURIComponent(encEmail);
      await fetch("/scan/watched/" + encodeURIComponent(email), { method: "POST" });
      loadDashboard();
    }
    async function runScheduled() {
      await fetch("/scans/scheduled/run", { method: "POST" });
      document.getElementById("watchMsg").textContent = "Scheduled scan completed.";
      loadDashboard();
    }
    loadDashboard();
  </script>
</body>
</html>
"""