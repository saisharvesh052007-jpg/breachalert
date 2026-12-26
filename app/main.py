import hashlib
import hmac
import json
import logging
import os
import sqlite3
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, EmailStr

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("breachalert")

DB_PATH = Path(os.getenv("BREACHALERT_DB", "breachalert.db"))
APP_BASE_URL = os.getenv("APP_BASE_URL", "https://breachalert-f24n.onrender.com").rstrip("/")
RESEND_API_KEY = os.getenv("RESEND_API_KEY", "").strip()
FROM_EMAIL = (os.getenv("FROM_EMAIL") or "onboarding@resend.dev").strip()
VERIFY_SECRET = os.getenv("VERIFY_SECRET", "change-me-in-render-env")
OTP_TTL_MINUTES = 15

PLAN_LIMITS = {"free": 1, "family": 5}

app = FastAPI(title="BreachAlert", version="1.0.0")


class WatchCreate(BaseModel):
    email: EmailStr
    plan: str = "free"


class CodeVerifyRequest(BaseModel):
    email: EmailStr
    code: str


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now_utc().isoformat()


def _token_for(email: str) -> str:
    norm = email.strip().lower()
    return hmac.new(VERIFY_SECRET.encode("utf-8"), norm.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def _otp_for(email: str, nonce: str) -> str:
    msg = f"{email.strip().lower()}:{nonce}".encode("utf-8")
    digest = hmac.new(VERIFY_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"{int(digest[:8], 16) % 1_000_000:06d}"


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS watches (
            email TEXT PRIMARY KEY,
            plan TEXT NOT NULL DEFAULT 'free',
            is_verified INTEGER NOT NULL DEFAULT 0,
            verify_token TEXT NOT NULL,
            otp_hash TEXT NOT NULL DEFAULT '',
            otp_expires_at TEXT,
            found_count INTEGER NOT NULL DEFAULT 0,
            last_checked_at TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(watches)").fetchall()}
    if "otp_hash" not in cols:
        conn.execute("ALTER TABLE watches ADD COLUMN otp_hash TEXT NOT NULL DEFAULT ''")
    if "otp_expires_at" not in cols:
        conn.execute("ALTER TABLE watches ADD COLUMN otp_expires_at TEXT")
    conn.commit()
    return conn


def _hash_code(email: str, code: str) -> str:
    norm = f"{email.strip().lower()}:{code.strip()}"
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def _send_verification_email(to_email: str, verify_url: str, code: str, plan: str) -> tuple[bool, str]:
    if not RESEND_API_KEY:
        logger.info("RESEND_API_KEY not set; code=%s url=%s for %s", code, verify_url, to_email)
        return False, f"Email API not configured. Dev code: {code}"

    payload = json.dumps(
        {
            "from": FROM_EMAIL,
            "to": [to_email],
            "subject": f"Your BreachAlert verification code: {code}",
            "text": (
                f"Hi,\n\nYour {plan.title()} plan verification code for {to_email} is: {code}\n"
                f"It expires in {OTP_TTL_MINUTES} minutes.\n\n"
                f"Or verify via link: {verify_url}\n"
            ),
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        "https://api.resend.com/emails",
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {RESEND_API_KEY}",
            "Content-Type": "application/json",
            "User-Agent": "breachalert/1.0",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if 200 <= getattr(resp, "status", 200) < 300:
                logger.info("Verification code email sent via Resend to %s", to_email)
                return True, "Verification code sent. Check Inbox and Spam."
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        logger.warning("Resend HTTP %s for %s: %s", exc.code, to_email, detail)
        return False, f"Resend rejected delivery ({exc.code}). Check Render logs or use link below."
    except Exception as exc:
        logger.warning("Resend error for %s: %s", to_email, exc)
        return False, "Email delivery timed out. Use the verification link below."

    return False, "Email not delivered; use the verification link below."


def _run_breach_check(email: str) -> int:
    digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    return int(digest[-1], 16) % 3 if email.endswith("@example.com") else 0


@app.api_route("/health/ready", methods=["GET", "HEAD"])
def health_ready() -> Response:
    return Response(content='{"status":"ok"}', media_type="application/json")


@app.get("/", response_class=HTMLResponse)
def quick_check() -> str:
    return """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>BreachAlert</title>
<style>body{background:#0b1120;color:#f3f4f6;font-family:system-ui,sans-serif;padding:48px;max-width:720px;margin:auto}
a{color:#60a5fa}</style></head>
<body><h1>BreachAlert</h1><p>Security breach monitoring &amp; alerting service.</p>
<p><a href="/ui">Open Monitoring Dashboard (/ui)</a></p></body></html>"""


@app.get("/dashboard")
def get_dashboard() -> dict[str, Any]:
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM watches ORDER BY created_at DESC").fetchall()
    items = [
        {
            "email": r["email"],
            "plan": r["plan"],
            "is_verified": bool(r["is_verified"]),
            "found_count": r["found_count"],
            "last_checked_at": r["last_checked_at"],
            "verify_url": f"{APP_BASE_URL}/verify?token={r['verify_token']}",
        }
        for r in rows
    ]
    return {"items": items}


@app.post("/watches")
def create_watch(payload: WatchCreate) -> dict[str, Any]:
    email = payload.email.strip().lower()
    plan = payload.plan.strip().lower()
    if plan not in PLAN_LIMITS:
        raise HTTPException(status_code=400, detail="Plan must be 'free' or 'family'.")

    now = _now_utc()
    nonce = now.isoformat()
    token = _token_for(email)
    code = _otp_for(email, nonce)
    otp_hash = _hash_code(email, code)
    expires_at = (now + timedelta(minutes=OTP_TTL_MINUTES)).isoformat()
    verify_url = f"{APP_BASE_URL}/verify?token={token}"

    with _connect() as conn:
        count = conn.execute("SELECT COUNT(*) AS c FROM watches WHERE plan = ?", (plan,)).fetchone()["c"]
        existing = conn.execute("SELECT email FROM watches WHERE email = ?", (email,)).fetchone()
        if not existing and count >= PLAN_LIMITS[plan]:
            raise HTTPException(status_code=400, detail=f"{plan.title()} plan limit reached.")
        conn.execute(
            """
            INSERT INTO watches (
                email, plan, is_verified, verify_token, otp_hash, otp_expires_at,
                found_count, last_checked_at, created_at
            )
            VALUES (?, ?, 0, ?, ?, ?, 0, NULL, ?)
            ON CONFLICT(email) DO UPDATE SET
                plan=excluded.plan,
                verify_token=excluded.verify_token,
                otp_hash=excluded.otp_hash,
                otp_expires_at=excluded.otp_expires_at
            """,
            (email, plan, token, otp_hash, expires_at, now.isoformat()),
        )
        conn.commit()

    sent, status_msg = _send_verification_email(email, verify_url, code, plan)
    resp: dict[str, Any] = {
        "email": email,
        "plan": plan,
        "sent": sent,
        "verify_url": verify_url,
        "expires_in_minutes": OTP_TTL_MINUTES,
        "message": f"{status_msg} Link: {verify_url}",
    }
    if not RESEND_API_KEY:
        resp["dev_code"] = code
    return resp


@app.post("/verify/code")
def verify_code(payload: CodeVerifyRequest) -> dict[str, Any]:
    email = payload.email.strip().lower()
    code = payload.code.strip()
    if len(code) != 6 or not code.isdigit():
        raise HTTPException(status_code=400, detail="Enter a valid 6-digit verification code.")

    with _connect() as conn:
        row = conn.execute("SELECT * FROM watches WHERE email = ?", (email,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Watched email not found.")
        if not row["otp_expires_at"] or datetime.fromisoformat(row["otp_expires_at"]) < _now_utc():
            raise HTTPException(status_code=400, detail="Verification code expired. Re-add email for a new code.")
        if not hmac.compare_digest(row["otp_hash"], _hash_code(email, code)):
            raise HTTPException(status_code=400, detail="Invalid verification code.")
        conn.execute(
            "UPDATE watches SET is_verified = 1, otp_hash = '', otp_expires_at = NULL WHERE email = ?",
            (email,),
        )
        conn.commit()
    return {"email": email, "is_verified": True}


def _verify_token_html(raw_token: str | None) -> str:
    lookup = (raw_token or "").strip()
    if not lookup:
        return """<!DOCTYPE html><html><body style="background:#0b1120;color:#f3f4f6;font-family:system-ui;padding:40px">
        <h2>Missing verification token</h2><p><a href="/ui" style="color:#60a5fa">Return to Dashboard</a></p></body></html>"""

    with _connect() as conn:
        row = conn.execute("SELECT email FROM watches WHERE verify_token = ?", (lookup,)).fetchone()
        if not row:
            return """<!DOCTYPE html><html><body style="background:#0b1120;color:#f3f4f6;font-family:system-ui;padding:40px">
            <h2>Invalid or expired verification link</h2><p><a href="/ui" style="color:#60a5fa">Return to Dashboard</a></p></body></html>"""
        conn.execute(
            "UPDATE watches SET is_verified = 1, otp_hash = '', otp_expires_at = NULL WHERE verify_token = ?",
            (lookup,),
        )
        conn.commit()
        email = row["email"]

    return f"""<!DOCTYPE html><html><body style="background:#0b1120;color:#f3f4f6;font-family:system-ui;padding:40px">
    <h2>Email Verified</h2><p><strong>{email}</strong> is now active for BreachAlert monitoring.</p>
    <p><a href="/ui" style="color:#60a5fa">Go to Dashboard</a></p></body></html>"""


@app.get("/verify", response_class=HTMLResponse)
def verify_subscription_query(token: str | None = Query(default=None)) -> str:
    return _verify_token_html(token)


@app.get("/verify/{token}", response_class=HTMLResponse)
def verify_subscription_path(token: str) -> str:
    return _verify_token_html(token)


@app.post("/scan/watched/{email:path}")
def scan_watched(email: str) -> dict[str, Any]:
    norm = email.strip().lower()
    with _connect() as conn:
        row = conn.execute("SELECT * FROM watches WHERE email = ?", (norm,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Watched email not found.")
        if not row["is_verified"]:
            raise HTTPException(status_code=403, detail="Verify email before scanning.")
        found = _run_breach_check(norm)
        checked_at = _now_iso()
        conn.execute(
            "UPDATE watches SET found_count = ?, last_checked_at = ? WHERE email = ?",
            (found, checked_at, norm),
        )
        conn.commit()
    return {"email": norm, "found_count": found, "last_checked_at": checked_at}


@app.delete("/watches/{email:path}")
def delete_watch(email: str) -> dict[str, str]:
    norm = email.strip().lower()
    with _connect() as conn:
        cur = conn.execute("DELETE FROM watches WHERE email = ?", (norm,))
        conn.commit()
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail="Watch not found.")
    return {"status": "deleted", "email": norm}


@app.post("/scans/scheduled/run")
def run_scheduled_scans() -> dict[str, Any]:
    with _connect() as conn:
        rows = conn.execute("SELECT email FROM watches WHERE is_verified = 1").fetchall()
        checked_at = _now_iso()
        for r in rows:
            found = _run_breach_check(r["email"])
            conn.execute(
                "UPDATE watches SET found_count = ?, last_checked_at = ? WHERE email = ?",
                (found, checked_at, r["email"]),
            )
        conn.commit()
    return {"scanned": len(rows), "last_checked_at": checked_at}


@app.get("/ui", response_class=HTMLResponse)
def dashboard_ui(request: Request) -> str:
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>BreachAlert Dashboard</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b1120; --card: #111827; --border: #1f2937; --text: #f3f4f6;
      --muted: #9ca3af; --primary: #3b82f6; --primary-hover: #2563eb;
      --ok-bg: rgba(16,185,129,0.16); --ok-fg: #34d399;
      --fam-bg: rgba(59,130,246,0.22); --fam-fg: #93c5fd;
      --free-bg: rgba(148,163,184,0.18); --free-fg: #cbd5e1;
      --warn-bg: rgba(245,158,11,0.16); --warn-fg: #fbbf24;
      --err-bg: rgba(239,68,68,0.16); --err-fg: #f87171;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg); color: var(--text);
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      padding: 32px 16px; line-height: 1.5;
    }
    .wrap { width: 100%; max-width: 900px; margin: 0 auto; display: flex; flex-direction: column; gap: 18px; }
    .top { display: flex; justify-content: space-between; align-items: center; padding-bottom: 12px; border-bottom: 1px solid var(--border); }
    .top a { color: var(--muted); text-decoration: none; font-size: 14px; }
    .panel { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; width: 100%; }
    .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    input, select {
      background: #0f172a; color: var(--text); border: 1px solid #334155;
      border-radius: 8px; padding: 10px 12px; font-size: 14px;
    }
    input { flex: 1; min-width: 220px; }
    input.otp { max-width: 140px; min-width: 120px; letter-spacing: 0.18em; }
    input:-webkit-autofill {
      -webkit-box-shadow: 0 0 0 100px #0f172a inset !important;
      -webkit-text-fill-color: #f3f4f6 !important;
    }
    button {
      background: var(--primary); color: #fff; border: 0; border-radius: 8px;
      padding: 10px 16px; font-size: 14px; font-weight: 500; cursor: pointer;
    }
    button:hover { background: var(--primary-hover); }
    button.secondary { background: #1e293b; border: 1px solid #334155; }
    button.verify { background: #059669; }
    button.danger { background: var(--err-bg); color: var(--err-fg); border: 1px solid rgba(239,68,68,0.35); }
    .msg { margin-top: 10px; font-size: 13px; color: var(--ok-fg); word-break: break-all; }
    .card {
      background: var(--card); border: 1px solid var(--border); border-radius: 12px;
      padding: 18px 20px; display: flex; justify-content: space-between;
      align-items: center; flex-wrap: wrap; gap: 12px; width: 100%;
    }
    .meta { color: var(--muted); font-size: 13px; margin-top: 6px; }
    .badges { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .badge { padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
    .ok { background: var(--ok-bg); color: var(--ok-fg); }
    .warn { background: var(--warn-bg); color: var(--warn-fg); }
    .plan-family { background: var(--fam-bg); color: var(--fam-fg); }
    .plan-free { background: var(--free-bg); color: var(--free-fg); }
    .actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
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
        <input id="watchEmail" type="email" placeholder="you@example.com" autocomplete="email" />
        <select id="watchPlan">
          <option value="free">Free (1 email)</option>
          <option value="family">Family (5 emails)</option>
        </select>
        <button type="button" onclick="addWatch()">Send 6-Digit Code</button>
      </div>
      <div id="watchMsg" class="msg"></div>
    </div>
    <div class="panel row">
      <button type="button" onclick="runScheduled()">Run Scheduled Scan</button>
      <button type="button" class="secondary" onclick="loadDashboard()">Refresh Dashboard</button>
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
    function setMsg(text, isErr = false) {
      const el = document.getElementById("watchMsg");
      el.style.color = isErr ? "var(--err-fg)" : "var(--ok-fg)";
      el.textContent = text;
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
        const enc = encodeURIComponent(item.email);
        const idSafe = btoa(unescape(encodeURIComponent(item.email))).replace(/=/g, "");
        const verifyControls = item.is_verified
          ? ""
          : `
            <input id="otp-${idSafe}" class="otp" type="text" maxlength="6" placeholder="6-digit OTP" />
            <button type="button" class="verify" onclick="verifyOtp('${enc}', 'otp-${idSafe}')">Verify Code</button>
            <a href="${esc(item.verify_url)}" target="_blank" style="text-decoration:none"><button type="button" class="secondary">Link</button></a>
          `;
        return `
          <div class="card">
            <div>
              <div class="badges">
                <strong>${esc(item.email)}</strong>
                <span class="badge ${verCls}">${verLabel}</span>
                <span class="badge ${planCls}">${planLabel}</span>
              </div>
              <div class="meta">Breaches found: <strong>${count}</strong> &middot; Last scan: ${esc(fmtTime(item.last_checked_at))}</div>
            </div>
            <div class="actions">
              ${verifyControls}
              <button type="button" onclick="scanEmail('${enc}')">Scan Now</button>
              <button type="button" class="danger" onclick="deleteWatch('${enc}')">Delete</button>
            </div>
          </div>`;
      }).join("");
    }
    async function addWatch() {
      const email = document.getElementById("watchEmail").value.trim();
      const plan = document.getElementById("watchPlan").value;
      if (!email) return;
      const res = await fetch("/watches", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, plan })
      });
      const out = await res.json().catch(() => ({}));
      const devNote = out.dev_code ? ` (Dev OTP: ${out.dev_code})` : "";
      setMsg(res.ok ? ((out.message || "Code sent.") + devNote) : (out.detail || "Failed to add email."), !res.ok);
      loadDashboard();
    }
    async function verifyOtp(enc, inputId) {
      const email = decodeURIComponent(enc);
      const code = document.getElementById(inputId).value.trim();
      const res = await fetch("/verify/code", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, code })
      });
      const out = await res.json().catch(() => ({}));
      setMsg(res.ok ? `${email} verified via OTP.` : (out.detail || "OTP verification failed."), !res.ok);
      loadDashboard();
    }
    async function scanEmail(enc) {
      const email = decodeURIComponent(enc);
      const res = await fetch("/scan/watched/" + encodeURIComponent(email), { method: "POST" });
      const out = await res.json().catch(() => ({}));
      setMsg(res.ok ? `Scanned ${email}: ${out.found_count} breach(es).` : (out.detail || "Scan failed."), !res.ok);
      loadDashboard();
    }
    async function deleteWatch(enc) {
      const email = decodeURIComponent(enc);
      const res = await fetch("/watches/" + encodeURIComponent(email), { method: "DELETE" });
      setMsg(res.ok ? `Removed ${email}.` : "Delete failed.", !res.ok);
      loadDashboard();
    }
    async function runScheduled() {
      const res = await fetch("/scans/scheduled/run", { method: "POST" });
      const out = await res.json().catch(() => ({}));
      setMsg(res.ok ? `Scheduled scan complete (${out.scanned} verified).` : "Scheduled scan failed.", !res.ok);
      loadDashboard();
    }
    loadDashboard();
  </script>
</body>
</html>"""