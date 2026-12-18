import pytest

from app.services.hibp_client import HIBPClient, HIBPRateLimitError


@pytest.mark.asyncio
async def test_fallback_when_no_api_key():
    client = HIBPClient(api_key="")
    result = await client.check_email("test@example.com")

    assert result.mode == "fallback"
    assert result.breached is False
    assert result.breaches == []
    assert result.warning is not None


@pytest.mark.asyncio
async def test_rate_limit_429_raises_with_retry_after(monkeypatch: pytest.MonkeyPatch):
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