import pytest

from app.services.hibp_client import HIBPClient, HIBPRateLimitError


@pytest.mark.asyncio
async def test_xposedornot_analytics_when_no_api_key(monkeypatch):
    class FakeResponse:
        status_code = 200
        content = b"{}"

        def raise_for_status(self):
            return None

        def json(self):
            return {
                "ExposedBreaches": {
                    "breaches_details": [
                        {
                            "breach": "ExampleLeak",
                            "domain": "example.com",
                            "xposed_date": "2024",
                            "xposed_data": "Email addresses;Passwords",
                        }
                    ]
                }
            }

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, *args, **kwargs):
            return FakeResponse()

    monkeypatch.setattr("app.services.hibp_client.httpx.AsyncClient", FakeAsyncClient)
    client = HIBPClient(api_key="")
    result = await client.check_email("test@example.com")

    assert result.mode == "live"
    assert result.breached is True
    assert result.breaches[0]["Title"] == "ExampleLeak"
    assert result.breaches[0]["BreachDate"] == "2024"
    assert result.breaches[0]["DataClasses"] == ["Email addresses", "Passwords"]


@pytest.mark.asyncio
async def test_rate_limit_429_raises_with_retry_after(monkeypatch):
    class FakeResponse:
        status_code = 429
        headers = {"Retry-After": "4"}

        def raise_for_status(self):
            return None

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, *args, **kwargs):
            return FakeResponse()

    monkeypatch.setattr("app.services.hibp_client.httpx.AsyncClient", FakeAsyncClient)
    client = HIBPClient(api_key="test-key")

    with pytest.raises(HIBPRateLimitError) as exc_info:
        await client.check_email("user@example.com")

    assert exc_info.value.retry_after_seconds == 4