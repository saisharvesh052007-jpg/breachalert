from __future__ import annotations


def build_actionable_advice(data_classes: list[str] | None) -> list[str]:
    normalized = {str(item).strip().lower() for item in (data_classes or []) if str(item).strip()}
    advice: list[str] = []

    if any("password" in item or "credential" in item for item in normalized):
        advice.append(
            "Use a Password Manager to generate and store a unique replacement password immediately."
        )

    if any("credit" in item or "card" in item or "financial" in item or "bank" in item for item in normalized):
        advice.append(
            "Freeze your credit with bureaus, monitor statements closely, and replace exposed cards."
        )

    if any("phone" in item or "sms" in item or "mobile" in item for item in normalized):
        advice.append(
            "Watch for SIM-swap and smishing attempts; move 2FA off SMS to an authenticator app."
        )

    if any("dob" in item or "birth" in item or "ssn" in item or "address" in item for item in normalized):
        advice.append(
            "Enable identity-theft alerts and scrutinize unsolicited account-recovery requests."
        )

    advice.append("Enable 2FA/MFA on the affected account and revoke active sessions.")
    return advice