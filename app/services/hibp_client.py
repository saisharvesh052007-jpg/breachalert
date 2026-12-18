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

        if not self.has_api_key:
            return HIBPBreachCheckResult(
                email=normalized_email,
                mode="fallback",
                breached=False,
                breaches=[],
                warning="HIBP_API_KEY not configured; returning fallback response.",
            )

        encoded_email = quote(normalized_email, safe="")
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