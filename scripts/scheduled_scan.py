from __future__ import annotations

import asyncio
import os
import httpx


async def main() -> None:
    base_url = os.getenv("BREACHALERT_URL", "http://127.0.0.1:8000").rstrip("/")
    async with httpx.AsyncClient(timeout=60.0) as client:
        response = await client.post(f"{base_url}/scans/scheduled/run")
        response.raise_for_status()
        print(response.json())


if __name__ == "__main__":
    asyncio.run(main())