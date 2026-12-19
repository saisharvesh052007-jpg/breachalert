from __future__ import annotations

from dataclasses import dataclass
import hashlib
import httpx


@dataclass
class PasswordCheckResult:
    pwned: bool
    count: int
    prefix: str


class PasswordClient:
    def __init__(
        self,
        base_url: str = "https://api.pwnedpasswords.com",
        user_agent: str = "BreachAlert/1.0",
        timeout_seconds: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.user_agent = user_agent
        self.timeout_seconds = timeout_seconds

    async def check_password(self, password: str) -> PasswordCheckResult:
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:]

        url = f"{self.base_url}/range/{prefix}"
        headers = {
            "User-Agent": self.user_agent,
            "Add-Padding": "true",
        }

        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
            response = await client.get(url, headers=headers)

        response.raise_for_status()

        count = 0
        for line in response.text.splitlines():
            parts = line.strip().split(":")
            if len(parts) == 2 and parts[0].upper() == suffix:
                try:
                    count = int(parts[1])
                except ValueError:
                    count = 0
                break

        return PasswordCheckResult(
            pwned=count > 0,
            count=count,
            prefix=prefix,
        )