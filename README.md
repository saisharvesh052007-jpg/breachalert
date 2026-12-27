# BreachAlert — Data Breach Monitoring Platform

BreachAlert is a FastAPI-based web security monitoring application that tracks email addresses against public data breaches, verifies ownership before scanning, visualizes exposure timelines, and provides actionable remediation advice.

- **Live Demo:** https://breachalert-f24n.onrender.com/ui
- **GitHub Repository:** https://github.com/saisharvesh052007-jpg/breachalert

---

## Key Features

### Phase 1: Monitoring Engine
- **Data Sources:** Integrates with the **XposedOrNot** and **Have I Been Pwned (HIBP)** APIs (isolated in `app/scanner.py`).
- **Rate Limiting & Caching:** Uses a caching layer (`app/cache.py`) to avoid redundant external API requests and stay within free-tier rate limits.
- **Ad-Hoc Scan:** Immediately checks a watched email address once verified.
- **Scheduled Scan:** Supports nightly automated re-checks across all verified watch list entries.

### Phase 2: Secure User Dashboard
- **Watch List Management:** Add and manage multiple email addresses.
- **Ownership Verification:** Requires a **6-digit OTP code** (or fallback verification link) before monitoring begins, preventing unauthorized scanning.
- **Breach Timeline:** Displays historical exposure records and leaked data types (e.g., passwords, emails, phone numbers).

### Phase 3: Alerting & Remediation
- **Instant Notifications:** Sends OTP codes and alerts via the **Resend HTTPS API** (`app/mailer.py`).
- **Actionable Advice:** Rule-based remediation guidance (`app/advice.py`) tailored to the exposed data classes (e.g., password manager recommendations, credit freeze guidance).

### Phase 4: Tiered Plans (MVP)
- **Free Plan:** 1 monitored email with manual ad-hoc scans.
- **Family Plan:** Up to 5 monitored emails with automated daily scans (SMS alerts modeled as part of the tier specification).

---

## API Integration, Rate Limiting & Data Retention

- **Authentication & Secrets:** API keys and signing secrets (`RESEND_API_KEY`, `FROM_EMAIL`, `VERIFY_SECRET`) are loaded exclusively from environment variables (Render Environment / local `.env`, excluded from Git via `.gitignore`).
- **Rate Limiting Strategy:** Outbound breach lookups are cached via `app/cache.py` to minimize repeated requests to XposedOrNot / HIBP.
- **Privacy-First Data Retention:** BreachAlert does **not** store plain-text leaked passwords or raw credential dumps. Only watched email status, verification state, breach metadata, and summary data classes are retained in SQLite (`breachalert.db`).
- **Path-Traversal Guard:** `starter/core.py` enforces project-root resolution in `load_fixture()` and rejects paths escaping the repository with `ValueError`.

---

## Architecture Notes (Free-Tier MVP)

This internship build is deployed as a streamlined, zero-cost MVP on Render:
- **Backend & UI:** Consolidated **FastAPI** application (`app/main.py`) serving the `/ui` dashboard directly.
- **Database & Cache:** Local **SQLite** (`breachalert.db`) and lightweight caching (`app/cache.py`) instead of separate paid Redis/PostgreSQL instances.
- **Email Delivery Sandbox:** Uses **Resend's free sandbox sender** (`onboarding@resend.dev`), which restricts outbound OTP emails to the account owner's verified email (`saisharvesh05