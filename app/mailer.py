from __future__ import annotations

import logging
import os
import httpx

logger = logging.getLogger("breachalert.mailer")


def _send_email_via_provider(to_email: str, subject: str, body: str) -> None:
    provider = os.getenv("MAIL_PROVIDER", "console").strip().lower()

    if provider == "sendgrid":
        api_key = os.getenv("SENDGRID_API_KEY", "").strip()
        sender = os.getenv("MAIL_FROM", "alerts@breachalert.local").strip()
        if not api_key:
            logger.warning("SENDGRID_API_KEY missing; falling back to console log.")
            logger.info("MAIL [to=%s] %s: %s", to_email, subject, body)
            return
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                "https://api.sendgrid.com/v3/mail/send",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "personalizations": [{"to": [{"email": to_email}]}],
                    "from": {"email": sender},
                    "subject": subject,
                    "content": [{"type": "text/plain", "value": body}],
                },
            )
            resp.raise_for_status()
        return

    if provider == "mailgun":
        api_key = os.getenv("MAILGUN_API_KEY", "").strip()
        domain = os.getenv("MAILGUN_DOMAIN", "").strip()
        sender = os.getenv("MAIL_FROM", f"BreachAlert <postmaster@{domain}>").strip()
        if not api_key or not domain:
            logger.warning("MAILGUN_API_KEY/DOMAIN missing; falling back to console log.")
            logger.info("MAIL [to=%s] %s: %s", to_email, subject, body)
            return
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                f"https://api.mailgun.net/v3/{domain}/messages",
                auth=("api", api_key),
                data={"from": sender, "to": to_email, "subject": subject, "text": body},
            )
            resp.raise_for_status()
        return

    logger.info("MAIL [to=%s] %s: %s", to_email, subject, body)


def send_verification_email(email: str, token: str) -> None:
    subject = "Confirm your BreachAlert subscription"
    body = (
        "Confirm your email ownership before monitoring begins.\n"
        f"Verification token: {token}\n"
        "If you did not request this, ignore this message."
    )
    _send_email_via_provider(email, subject, body)


def send_breach_alert_email(email: str, breaches: list[dict], plan: str = "free") -> None:
    titles = ", ".join(
        str(b.get("title") or b.get("Title") or b.get("name") or b.get("Name") or "Breach")
        for b in breaches
    )
    subject = f"BreachAlert: {len(breaches)} exposure(s) detected for {email}"
    body = (
        f"Plan: {plan}\n"
        f"Breaches found: {titles}\n"
        "Open your BreachAlert dashboard for exposed data types and remediation steps."
    )
    _send_email_via_provider(email, subject, body)

    if plan.strip().lower() == "family":
        send_sms_alert(email, f"BreachAlert ({plan}): {len(breaches)} breach(es) found for {email} ({titles}).")


def send_sms_alert(email: str, message: str) -> None:
    webhook_url = os.getenv("SMS_WEBHOOK_URL", "").strip()
    if not webhook_url:
        logger.info("SMS_ALERT [target=%s] %s", email, message)
        return
    with httpx.Client(timeout=10.0) as client:
        resp = client.post(webhook_url, json={"email": email, "message": message})
        resp.raise_for_status()