from fastapi.testclient import TestClient
import app.main as main_mod


def test_end_to_end_otp_and_link_flow(tmp_path, monkeypatch):
    monkeypatch.setattr(main_mod, "DB_PATH", tmp_path / "test_breachalert.db")
    monkeypatch.setattr(main_mod, "RESEND_API_KEY", "")
    monkeypatch.setattr(main_mod, "APP_BASE_URL", "http://testserver")

    client = TestClient(main_mod.app)

    assert client.get("/health/ready").status_code == 200
    assert client.head("/health/ready").status_code == 200
    assert client.get("/ui").status_code == 200

    res = client.post("/watches", json={"email": "student@example.com", "plan": "free"})
    assert res.status_code == 200
    body = res.json()
    token = body["verify_url"].split("token=")[-1]
    assert token

    blocked = client.post("/scan/watched/student@example.com")
    assert blocked.status_code == 403

    # Verify via 6-digit code endpoint (in dev/no-key mode, code is returned or derived in test)
    code_resp = client.post(
        "/verify/code",
        json={"email": "student@example.com", "code": body["dev_code"]},
    )
    assert code_resp.status_code == 200
    assert code_resp.json()["is_verified"] is True

    # Link route still works for compatibility
    verified_query = client.get(f"/verify?token={token}")
    assert verified_query.status_code == 200
    assert "Email Verified" in verified_query.text

    scanned = client.post("/scan/watched/student@example.com")
    assert scanned.status_code == 200
    assert "found_count" in scanned.json()

    sched = client.post("/scans/scheduled/run")
    assert sched.status_code == 200
    assert sched.json()["scanned"] == 1

    deleted = client.delete("/watches/student@example.com")
    assert deleted.status_code == 200
    assert deleted.json()["status"] == "deleted"