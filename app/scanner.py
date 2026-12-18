from dataclasses import dataclass
from typing import Any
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

    # Local test mode when no HIBP API key is set yet
    if not settings.hibp_api_key and settings.env == "development":
        if clean_email.endswith("@example.com"):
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

    url = f"{settings.hibp_base_url}/breachedaccount/{clean_email}"
    headers = {
        "User-Agent": settings.hibp_user_agent,
        "hibp-api-key": settings.hibp_api_key,
    }

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(url, headers=headers, params={"truncateResponse": "false"})

    # 404 in HIBP means no breaches found for this email
    if resp.status_code == 404:
        return []

    if resp.status_code == 429:
        raise RuntimeError("Rate limit hit on breach API. Slow down requests or add caching.")

    resp.raise_for_status()
    data: list[dict[str, Any]] = resp.json()

    return [
        BreachResult(
            name=item.get("Name", ""),
            title=item.get("Title", item.get("Name", "")),
            domain=item.get("Domain", ""),
            breach_date=item.get("BreachDate", ""),
            data_classes=item.get("DataClasses", []),
        )
        for item in data
    ]