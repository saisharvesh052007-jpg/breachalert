import logging
import os
import smtplib
from email.message import EmailMessage
from typing import Any

logger = logging.getLogger("breachalert.mailer")


def _smtp_config() -> dict[str, str]:
    return {
        "host": os.getenv("SMTP_HOST", "").strip(),
        "port": os.getenv("SMTP_PORT", "587").strip(),
        "user": os.getenv("SMTP_USER", "").strip(),
        "password": os.getenv("SMTP_PASS", "").strip(),
        "from_email": (os.getenv("FROM_EMAIL") or os.getenv("SMTP_USER") or "").strip(),
    }


def _send_mail(to_email: str, subject: str, body: str, fallback_note: str = "") -> bool:
    cfg = _smtp_config()
    if not (cfg["host"] and cfg["user"] and cfg["password"] and cfg["from_email"]):
        logger.info("SMTP not configured for %s. %s", to_email, fallback_note)
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg["from_email"]
    msg["To"] = to_email
    msg.set_content(body)

    try:
        port = int(cfg["port"] or "587")
        with smtplib.SMTP(cfg["host"], port, timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(cfg["user"], cfg["password"])
            server.send_message(msg)
        logger.info("Email sent via SMTP to %s", to_email)
        return True
    except Exception as exc:
        logger.warning("SMTP send failed for %s (%s). %s", to_email, exc, fallback_note)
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
        return send_verification_email(to_email, verify_url, plan=plan)

    def send_breach_alert(self, to_email: str, breaches: list[Any], plan: str = "free") -> bool:
        return send_breach_alert_email(to_email, breaches, plan=plan)