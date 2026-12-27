from __future__ import annotations

import asyncio
import inspect

from app.advice import generate_advice
from app.config import settings
from app.mailer import send_breach_alert_email


def test_advice_password_and_credit_card_rules() -> None:
    tips = generate_advice(
        [
            {
                "name": "DemoLeak2025",
                "breach_date": "2025-03-14",
                "data_classes": ["Passwords", "Credit cards"],
            }
        ]
    )
    joined = " ".join(tips).lower()
    assert "password manager" in joined
    assert "freeze your credit" in joined


def test_mailer_skips_when_api_key_missing(monkeypatch) -> None:
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    for attr in ("resend_api_key", "RESEND_API_KEY"):
        if hasattr(settings, attr):
            monkeypatch.setattr(settings, attr, "")

    call = send_breach_alert_email(
        to_email="saisharvesh052007@gmail.com",
        breaches=[
            {
                "name": "DemoLeak2025",
                "breach_date": "2025-03-14",
                "data_classes": ["Passwords"],
            }
        ],
        plan="free",
    )
    result = asyncio.run(call) if inspect.isawaitable(call) else call
    assert result is False
