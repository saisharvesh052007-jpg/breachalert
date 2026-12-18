import pytest
from fastapi.testclient import TestClient

import app.cache as cache_module
import app.database as db_module
import app.main as main_module
from app.advice import build_actionable_advice


@pytest.fixture
def client(tmp_path, monkeypatch):
    test_db = tmp_path / "test_breachalert.db"
    monkeypatch.setattr(db_module, "DB_PATH", test_db)
    monkeypatch.setattr(cache_module, "get_connection", db_module.get_connection)
    monkeypatch.setattr(main_module, "get_connection", db_module.get_connection)

    db_module.init_db()
    cache_module._init_cache_table()
    main_module._ensure_scan_columns()

    with TestClient(main_module.app) as test_client:
        yield test_client


def test_health_and_security_headers(client):
    live = client.get("/health/live")
    assert live.status_code == 200
    assert live.json() == {"status": "alive"}

    ready = client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json() == {"status": "ready", "database": "ok"}
    assert ready.headers["X-Content-Type-Options"] == "nosniff"
    assert ready.headers["X-Frame-Options"] == "DENY"
    assert "X-Request-ID" in ready.headers


def test_scan_caches_second_request(client):
    first = client.post("/scan", json={"email": "demo@example.com"})
    assert first.status_code == 200
    body1 = first.json()
    assert body1["found_count"] == 1
    assert body1["cache_hit"] is False

    second = client.post("/scan", json={"email": "demo@example.com"})
    assert second.status_code == 200
    body2 = second.json()
    assert body2["cache_hit"] is True


def test_watch_verify_scan_and_dashboard_flow(client):
    watch = client.post("/watch", json={"email": "owner@example.com", "plan": "free"})
    assert watch.status_code == 200
    watch_data = watch.json()
    assert watch_data["status"] == "pending_verification"
    token = watch_data["dev_verification_token"]
    assert token

    # Unverified email cannot be scanned via watched endpoint
    blocked = client.post("/scan/watched/owner@example.com")
    assert blocked.status_code == 403

    # Free tier enforces 1-email limit
    second_watch = client.post("/watch", json={"email": "extra@example.com", "plan": "free"})
    assert second_watch.status_code == 403

    # Verify ownership
    verify = client.post("/watch/verify", json={"token": token})
    assert verify.status_code == 200
    assert verify.json()["status"] == "verified"

    # Scan watched email and confirm dashboard persists results
    scan = client.post("/scan/watched/owner@example.com")
    assert scan.status_code == 200
    assert scan.json()["found_count"] == 1

    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    dash_data = dashboard.json()
    assert dash_data["total_watched"] == 1
    assert dash_data["items"][0]["is_verified"] is True


def test_scheduled_scans_and_advice_rules():
    scheduled_advice = build_actionable_advice(["Email addresses", "Passwords"])
    assert any("Password Manager" in line for line in scheduled_advice)

    card_advice = build_actionable_advice(["Credit cards"])
    assert any("freeze" in line.lower() for line in card_advice)