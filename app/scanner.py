from __future__ import annotations

from dataclasses import asdict, dataclass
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


def serialize_breach_results(results: list[BreachResult]) -> list[dict[str, Any]]:
    """Convert BreachResult objects into JSON-safe dicts for DB storage and UI rendering."""
    return [asdict(item) for item in results]


def normalize_breach_records(raw_records: Any) -> list[dict[str, Any]]:
    """Normalize stored DB records or API payloads into consistent timeline entries."""
    if not isinstance(raw_records, list):
        return []

    normalized: list[dict[str, Any]] = []
    for item in raw_records:
        if isinstance(item, BreachResult):
            normalized.append(asdict(item))
            continue
        if isinstance(item, str):
            clean = item.strip()
            if not clean:
                continue
            normalized.append(
                {
                    "name": clean,
                    "title": clean,
                    "domain": "",
                    "breach_date": "Unknown",
                    "data_classes": [],
                }
            )
            continue
        if isinstance(item, dict):
            name = str(item.get("name") or item.get("breach") or item.get("Name") or "Unknown Breach").strip()
            title = str(item.get("title") or item.get("Title") or name).strip()
            domain = str(item.get("domain") or item.get("Domain") or "").strip()
            breach_date = str(
                item.get("breach_date")
                or item.get("xposed_date")
                or item.get("BreachDate")
                or item.get("date")
                or "Unknown"
            ).strip()
            raw_classes = (
                item.get("data_classes")
                if item.get("data_classes") is not None
                else item.get("xposed_data") or item.get("DataClasses") or []
            )
            if isinstance(raw_classes, str):
                data_classes = [c.strip() for c in raw_classes.replace(",", ";").split(";") if c.strip()]
            elif isinstance(raw_classes, list):
                data_classes = [str(c).strip() for c in raw_classes if str(c).strip()]
            else:
                data_classes = []

            normalized.append(
                {
                    "name": name or "Unknown Breach",
                    "title": title or name or "Unknown Breach",
                    "domain": domain,
                    "breach_date": breach_date or "Unknown",
                    "data_classes": data_classes,
                }
            )
    return normalized


async def scan_email_for_breaches(email: str) -> list[BreachResult]:
    clean_email = email.strip().lower()

    if not getattr(settings, "hibp_api_key", None):
        if getattr(settings, "env", "") == "development" and clean_email.endswith("@example.com"):
            return [
                BreachResult(
                    name="DemoLeak2025",
                    title="Demo Leak 2025",
                    domain="example.org",
                    breach_date="2025-03-14",
                    data_classes=["Email addresses", "Passwords", "Usernames"],
                ),
                BreachResult(
                    name="DemoFinance2024",
                    title="Demo Finance 2024",
                    domain="pay.example.org",
                    breach_date="2024-11-02",
                    data_classes=["Email addresses", "Phone numbers", "Credit cards"],
                ),
            ]

    analytics_url = f"https://api.xposedornot.com/v1/breach-analytics?email={clean_email}"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(analytics_url)
            if resp.status_code == 200:
                payload = resp.json()
                details = (
                    (payload.get("ExposedBreaches") or {}).get("breaches_details")
                    or payload.get("breaches_details")
                    or []
                )
                if details:
                    rows = normalize_breach_records(details)
                    return [BreachResult(**row) for row in rows]
    except Exception:
        pass

    check_url = f"https://api.xposedornot.com/v1/check-email/{clean_email}"
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(check_url)
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        data = resp.json()
        breaches = data.get("breaches", [])
        if breaches and isinstance(breaches[0], list):
            breaches = breaches[0]
        rows = normalize_breach_records(breaches)
        return [BreachResult(**row) for row in rows]