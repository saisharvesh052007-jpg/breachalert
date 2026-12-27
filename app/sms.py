import os
import re
import httpx

E164_RE = re.compile(r"^\+[1-9]\d{7,14}\$")

def normalize_phone(phone: str | None) -> str | None:
    if not phone:
        return None
    cleaned = re.sub(r"[\s\-\(\)]", "", phone.strip())
    return cleaned if E164_RE.match(cleaned) else None

def send_breach_sms(to_phone: str | None, email: str, new_breaches: list[dict]) -> dict:
    if not new_breaches:
        return {"sent": False, "reason": "no_new_breaches"}

    provider = (os.getenv("SMS_PROVIDER") or "disabled").strip().lower()
    if provider != "twilio":
        return {"sent": False, "reason": "sms_disabled"}

    phone = normalize_phone(to_phone)
    if not phone:
        return {"sent": False, "reason": "invalid_phone"}

    sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    token = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
    from_num = os.getenv("TWILIO_FROM_NUMBER", "").strip()
    if not (sid and token and from_num):
        return {"sent": False, "reason": "missing_twilio_env"}

    top = new_breaches[0]
    name = top.get("title") or top.get("name") or "Breach"
    body = (
        f"BreachAlert: {len(new_breaches)} new breach(es) for {email}. "
        f"Latest: {name}. Reset password / review dashboard."
    )[:160]

    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
    with httpx.Client(timeout=15.0) as client:
        resp = client.post(
            url,
            auth=(sid, token),
            data={"From": from_num, "To": phone, "Body": body},
        )
    if resp.status_code in (200, 201):
        return {"sent": True, "sid": resp.json().get("sid")}
    return {"sent": False, "reason": f"twilio_{resp.status_code}", "detail": resp.text[:200]}
