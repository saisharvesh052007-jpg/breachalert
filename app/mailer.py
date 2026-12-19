import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any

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


def send_breach_alert_email(to_email: str, breaches: list[Any], plan: str = "free") -> bool:
    count = len(breaches) if isinstance(breaches, list) else 0
    subject = f"BreachAlert: {count} breach(es) found for {to_email}"
    details = "\n".join(f"- {b}" for b in breaches) if count else "No details provided."
    body = (
        f"Hi,\n\n"
        f"Your {plan.title()} plan scan detected {count} breach(es) for {to_email}:\n"
        f"{details}\n"
    )
    return _send_mail(to_email, subject, body, fallback_note=f"Breaches: {count}")


class Mailer:
    def send_verification(self, to_email: str, verify_url: str, plan: str = "free") -> bool:
        return send_verification_email