from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import quote
import httpx

from app.config import settings


@dataclass
class HIBPBreachCheckResult:
    email: str
    mode: str  # "live" | "fallback"
    breached: bool
    breaches: list[dict[str, Any]]
    retry_after_seconds: int | None = None
    warning: str | None = None


class HIBPRateLimitError(Exception):
    def __init__(self, retry_after_seconds: int, message: str) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


class HIBPAuthError(PermissionError):
    pass


def _parse_xposed_data(raw_data: Any) -> list[str]:
    if isinstance(raw_data, list):
        return [str(x).strip() for x in raw_data if str(x).strip()]
    if isinstance(raw_data, str) and raw_data.strip():
        return [item.strip() for item in raw_data.split(";") if item.strip()]
    return []


class HIBPClient:
    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        user_agent: str | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self.api_key = (settings.hibp_api_key if api_key is None else api_key).strip()
        self.base_url = (settings.hibp_base_url if base_url is None else base_url).rstrip("/")
        self.user_agent = (settings.hibp_user_agent if user_agent is None else user_agent).strip()
        self.timeout_seconds = timeout_seconds

    @property
    def has_api_key(self) -> bool:
        return bool(self.api_key)

    async def check_email(
        self,
        email: str,
        *,
        truncate_response: bool = False,
        include_unverified: bool = True,
    ) -> HIBPBreachCheckResult:
        normalized_email = email.strip().lower()
        encoded_email = quote(normalized_email, safe="")

        if not self.has_api_key:
            return await self._check_via_xposedornot_analytics(normalized_email, encoded_email)

        url = f"{self.base_url}/breachedaccount/{encoded_email}"
        params = {
            "truncateResponse": str(truncate_response).lower(),
            "includeUnverified": str(include_unverified).lower(),
        }
        headers = {
            "hibp-api-key": self.api_key,
            "User-Agent": self.user_agent,
        }

        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
            response = await client.get(url, headers=headers, params=params)

        if response.status_code == 404:
            return HIBPBreachCheckResult(
                email=normalized_email,
                mode="live",
                breached=False,
                breaches=[],
            )

        if response.status_code == 429:
            retry_after_raw = response.headers.get("Retry-After", "2")
            try:
                retry_after = max(1, int(float(retry_after_raw)))
            except ValueError:
                retry_after = 2
            raise HIBPRateLimitError(
                retry_after,
                f"HIBP rate limit hit (Retry-After: {retry_after}s).",
            )

        if response.status_code in (401, 403):
            raise HIBPAuthError("HIBP API rejected request; check HIBP_API_KEY.")

        response.raise_for_status()
        payload = response.json()
        breaches = payload if isinstance(payload, list) else []

        return HIBPBreachCheckResult(
            email=normalized_email,
            mode="live",
            breached=len(breaches) > 0,
            breaches=breaches,
        )

    async def _check_via_xposedornot_analytics(
        self, normalized_email: str, encoded_email: str
    ) -> HIBPBreachCheckResult:
        url = f"https://api.xposedornot.com/v1/breach-analytics?email={encoded_email}"
        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
            response = await client.get(url, headers={"User-Agent": self.user_agent})

        if response.status_code == 404:
            return HIBPBreachCheckResult(
                email=normalized_email,
                mode="live",
                breached=False,
                breaches=[],
                warning="Checked via XposedOrNot free analytics API.",
            )

        if response.status_code == 429:
            raise HIBPRateLimitError(
                2,
                "XposedOrNot rate limit hit (2 req/sec). Please wait a moment and retry.",
            )

        response.raise_for_status()
        payload = response.json() if response.content else {}

        exposed = payload.get("ExposedBreaches") if isinstance(payload, dict) else None
        details = (
            exposed.get("breaches_details", [])
            if isinstance(exposed, dict)
            else []
        )

        formatted: list[dict[str, Any]] = []
        for item in details:
            if not isinstance(item, dict):
                continue
            name = item.get("breach") or "Unknown Breach"
            formatted.append(
                {
                    "Name": name,
                    "Title": name,
                    "Domain": item.get("domain") or "",
                    "BreachDate": str(item.get("xposed_date") or ""),
                    "DataClasses": _parse_xposed_data(item.get("xposed_data")),
                }
            )

        return HIBPBreachCheckResult(
            email=normalized_email,
            mode="live",
            breached=len(formatted) > 0,
            breaches=formatted,
            warning="Checked via XposedOrNot free analytics API.",
        )