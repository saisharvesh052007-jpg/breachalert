from __future__ import annotations

from typing import Any


def generate_advice(breaches: list[dict[str, Any]]) -> list[str]:
    """Generate rule-based remediation advice from exposed data classes."""
    classes = {
        str(c).strip().lower()
        for breach in breaches
        for c in (breach.get("data_classes") or [])
        if str(c).strip()
    }
    advice: list[str] = []

    if any(k in c for c in classes for k in ("password", "credential")):
        advice.append(
            "Passwords exposed: Change this password immediately, enable 2FA, "
            "and use a Password Manager to create unique passwords for every site."
        )

    if any(k in c for c in classes for k in ("credit card", "payment card", "bank", "financial")):
        advice.append(
            "Credit card or financial data exposed: Freeze your credit immediately, "
            "request a replacement card, and monitor your statements for unauthorized charges."
        )

    if any(k in c for c in classes for k in ("phone", "mobile")):
        advice.append(
            "Phone number exposed: Watch out for SMS phishing/SIM-swapping and switch "
            "2FA from SMS to an authenticator app."
        )

    if any(k in c for c in classes for k in ("dob", "date of birth", "ssn", "government id", "address")):
        advice.append(
            "Personal identity data exposed: Place a fraud alert or credit freeze and "
            "review account-recovery settings."
        )

    if breaches and not advice:
        advice.append(
            "Account exposure detected: Be cautious of targeted phishing emails and enable MFA."
        )

    return advice