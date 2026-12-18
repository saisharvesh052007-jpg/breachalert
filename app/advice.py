def build_actionable_advice(data_classes: list[str]) -> list[str]:
    normalized = {item.strip().lower() for item in data_classes}
    advice: list[str] = []

    if any("password" in item for item in normalized):
        advice.append(
            "Passwords exposed: Change the password on the affected account immediately, "
            "rotate it anywhere else you reused it, enable 2FA, and store unique passwords "
            "in a Password Manager."
        )

    if any("credit card" in item or "payment" in item or "bank" in item for item in normalized):
        advice.append(
            "Financial/Credit card data exposed: Contact your bank or card issuer to freeze "
            "or replace the card, consider freezing your credit report, and monitor recent "
            "statements for unauthorized charges."
        )

    if any("phone" in item or "sms" in item for item in normalized):
        advice.append(
            "Phone number exposed: Watch out for targeted phishing texts/calls and ask your "
            "mobile carrier about a SIM-swap lock or PIN."
        )

    if any("dob" in item or "date of birth" in item or "address" in item or "ssn" in item for item in normalized):
        advice.append(
            "Personal identity details exposed: Be extra cautious of impersonation emails "
            "or calls using your personal details and enable multi-factor authentication on "
            "key accounts."
        )

    if not advice:
        advice.append(
            "Email/account metadata exposed: Stay alert for phishing emails referencing this "
            "service and verify sender addresses before clicking links or sharing credentials."
        )

    return advice