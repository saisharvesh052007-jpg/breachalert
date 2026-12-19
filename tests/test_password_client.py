import hashlib
import pytest

from app.services.password_client import PasswordClient


@pytest.mark.asyncio
async def test_check_password_found(monkeypatch):
    sample = "password123"
    suffix = hashlib.sha1(sample.encode("utf-8")).hexdigest().upper()[5:]

    class FakeResponse:
        text = f"00000000000000000000000000000000000:0\n{suffix}:12345\n"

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

    monkeypatch.setattr("app.services.password_client.httpx.AsyncClient", FakeAsyncClient)
    result = await PasswordClient().check_password(sample)

    assert result.pwned is True
    assert result.count == 12345


@pytest.mark.asyncio
async def test_check_password_not_found(monkeypatch):
    class FakeResponse:
        text = "00000000000000000000000000000000000:0\n"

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

    monkeypatch.setattr("app.services.password_client.httpx.AsyncClient", FakeAsyncClient)
    result = await PasswordClient().check_password("VeryUnique!Pass#2026")

    assert result.pwned is False
    assert result.count == 0