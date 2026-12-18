from __future__ import annotations

from dataclasses import dataclass
import httpx

from app.config import settings


@dataclass
class BreachResult:
    name: str
    title: str
    domain: str
    breach_date: str
    data_classes: list[str]


async def scan_email_for_breaches(email: str) -> list[BreachResult]:
    clean_email = email.strip().lower()

    # Fallback mode when no HIBP API key is configured
    if not settings.hibp_api_key:
        if settings.env == "development" and clean_email.endswith("@example.com"):
            return [
                BreachResult(
                    name="DemoLeak2025",
                    title="Demo Leak 2025",
                    domain="example.com",
                    breach_date="2025-03-10",
                    data_classes=["Email addresses", "Passwords"],
                )
            ]
        return []

    base_url = settings.hibp_base_url.rstrip("/")
    url = f"{base_url}/breachedaccount/{clean_email}"
    headers = {
        "User-Agent": settings.hibp_user_agent,
        "hibp-api-key": settings.hibp_api_key,
    }

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(
            url,
            headers=headers,
            params={"truncateResponse": "false"},
        )

    # 404 in HIBP means no breaches found for this email
    if resp.status_code == 404:
        return []

    if resp.status_code == 429:
        retry_after = resp.headers.get("Retry-After", "2")
        raise RuntimeError(
            f"Rate limit hit on breach API (Retry-After: {retry_after}s). Slow down requests or add caching."
        )

    if resp.status_code in (401, 403):
        raise PermissionError("HIBP API rejected the request; check HIBP_API_KEY.")

    resp.raise_for_status()
    payload = resp.json()
    if not isinstance(payload, list):
        return []

    return [
        BreachResult(
            name=item.get("Name", ""),
            title=item.get("Title", ""),
            domain=item.get("Domain", ""),
            breach_date=item.get("BreachDate", ""),
            data_classes=item.get("DataClasses", []),
        )
        for item in payload
    ]