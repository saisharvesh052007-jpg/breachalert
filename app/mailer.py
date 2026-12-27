from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any

from app.advice import generate_advice

logger = logging.getLogger("breachalert.mailer")

RESEND_ENDPOINT = "https://api.resend.com/emails"


def _resend_config() -> dict[str, str]:
    return {
        "api_key": os.getenv("RESEND_API_KEY", "").strip(),
        "from_email": (os.getenv("FROM_EMAIL") or "onboarding@resend.dev").strip(),
    }


def _send_mail(to_email: str, subject: str, text: str, fallback_note: str = "") -> bool:
    cfg = _resend_config()
    if not cfg["api_key"]:
        logger.info("RESEND_API_KEY not set for %s. %s", to_email, fallback_note)
        return False

    payload = json.dumps(
        {
            "from": cfg["from_email"],
            "to": [to_email],
            "subject": subject,
            "text": text,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        RESEND_ENDPOINT,
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {cfg['api_key']}",
            "Content-Type": "application/json",
            "User-Agent": "breachalert/1.0",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            status = getattr(resp, "status", 200)
            if 200 <= status < 300:
                logger.info("Email sent via Resend to %s", to_email)
                return True
            logger.warning("Resend returned status %s for %s. %s", status, to_email, fallback_note)
            return False
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        logger.warning("Resend HTTP %s for %s: %s. %s", exc.code, to_email, body, fallback_note)
        return False
    except Exception as exc:
        logger.warning("Resend send failed for %s (%s). %s", to_email, exc, fallback_note)
        return False


def send_verification_email(to_email: str, verify_url: str, plan: str = "free") -> bool:
    subject = "Confirm your BreachAlert subscription"
    body = (
        f"Hi,\n\n"
        f"Confirm your {plan.title()} plan monitoring subscription for {to_email}:\n"
        f"{verify_url}\n\n"
        f"If you did not request this, ignore this email."
    )
    return _send_mail(to_email, subject, body, fallback_note=f"Verify URL: {verify_url}")


def _format_breach_line(breach: Any) -> str:
    if isinstance(breach, dict):
        title = str(breach.get("title") or breach.get("name") or "Unknown Breach").strip()
        date = str(breach.get("breach_date") or breach.get("BreachDate") or "Unknown date").strip()
        domain = str(breach.get("domain") or "").strip()
        raw_classes = breach.get("data_classes") or breach.get("DataClasses") or []
        classes = ", ".join(str(c).strip() for c in raw_classes if str(c).strip()) if isinstance(raw_classes, list) else ""
        domain_part = f" ({domain})" if domain else ""
        classes_part = f" | Exposed: {classes}" if classes else ""
        return f"- {title}{domain_part} [{date}]{classes_part}"
    return f"- {breach}"


def send_breach_alert_email(to_email: str, breaches: list[Any], plan: str = "free") -> bool:
    breach_list = breaches if isinstance(breaches, list) else []
    count = len(breach_list)
    subject = f"BreachAlert: {count} new breach(es) found for {to_email}"
    details = "\n".join(_format_breach_line(b) for b in breach_list) if count else "No details provided."

    dict_breaches = [b for b in breach_list if isinstance(b, dict)]
    advice_items = generate_advice(dict_breaches)
    advice_section = ""
    if advice_items:
        advice_section = "\nRecommended Actions:\n" + "\n".join(f"- {tip}" for tip in advice_items) + "\n"

    body = (
        f"Hi,\n\n"
        f"Your {plan.title()} plan scan detected {count} new breach(es) for {to_email}:\n"
        f"{details}\n"
        f"{advice_section}"
    )
    return _send_mail(to_email, subject, body, fallback_note=f"Breaches: {count}")


class Mailer:
    def send_verification(self, to_email: str, verify_url: str, plan: str = "free") -> bool:
        return send_verification_email(to_email, verify_url, plan=plan)

    def send_breach_alert(self, to_email: str, breaches: list[Any], plan: str = "free") -> bool:
        return send_breach_alert_email(to_email, breaches, plan=plan)