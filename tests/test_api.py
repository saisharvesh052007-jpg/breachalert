from fastapi.testclient import TestClient
import app.main as main_mod


def test_watch_verify_scan_and_dashboard_flow(tmp_path, monkeypatch):
    monkeypatch.setattr(main_mod, "DB_PATH", tmp_path / "api_test.db")
    monkeypatch.setattr(main_mod, "RESEND_API_KEY", "")
    monkeypatch.setattr(main_mod, "APP_BASE_URL", "http://testserver")

    client = TestClient(main_mod.app)

    assert client.get("/health/ready").status_code == 200
    assert client.head("/health/ready").status_code == 200
    assert client.get("/ui").status_code == 200

    created = client.post(
        "/watches",
        json={"email": "api-check@example.com", "plan": "free"},
    )
    assert created.status_code == 200
    body = created.json()
    assert "dev_code" in body

    blocked = client.post("/scan/watched/api-check@example.com")
    assert blocked.status_code == 403

    verified = client.post(
        "/verify/code",
        json={"email": "api-check@example.com", "code": body["dev_code"]},
    )
    assert verified.status_code == 200
    assert verified.json()["is_verified"] is True

    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert any(item["email"] == "api-check@example.com" for item in dash.json()["items"])

    scanned = client.post("/scan/watched/api-check@example.com")
    assert scanned.status_code == 200
    assert "found_count" in scanned.json()

    sched = client.post("/scans/scheduled/run")
    assert sched.status_code == 200
    assert sched.json()["scanned"] == 1

    deleted = client.delete("/watches/api-check@example.com")
    assert deleted.status_code == 200
    assert deleted.json()["status"] == "deleted"


def test_verify_link_fallback_flow(tmp_path, monkeypatch):
    monkeypatch.setattr(main_mod, "DB_PATH", tmp_path / "api_link_test.db")
    monkeypatch.setattr(main_mod, "RESEND_API_KEY", "")
    monkeypatch.setattr(main_mod, "APP_BASE_URL", "http://testserver")

    client = TestClient(main_mod.app)

    created = client.post(
        "/watches",
        json={"email": "link-check@example.com", "plan": "family"},
    )
    assert created.status_code == 200
    verify_url = created.json()["verify_url"]
    token = verify_url.split("token=")[-1]

    res = client.get(f"/verify?token={token}")
    assert res.status_code == 200
    assert "Email Verified" in res.text

    scanned = client.post("/scan/watched/link-check@example.com")
    assert scanned.status_code == 200