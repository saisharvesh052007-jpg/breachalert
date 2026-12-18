import logging
from app.config import settings

logger = logging.getLogger("breachalert")


def send_verification_email(recipient_email: str, token: str) -> None:
    if settings.env.lower() == "development":
        logger.info(
            "DEV_MAILER: verification token generated for pending subscription "
            f"(token={token})"
        )
        return

    # Production hook: replace with SMTP / Resend / SendGrid API call
    # Never log the raw token or recipient PII in production logs.
    logger.info("Verification email queued via production mail provider.")