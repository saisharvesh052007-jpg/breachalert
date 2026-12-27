from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_daily_scan_rejects_unauthorized():
    r = client.post("/jobs/daily-scan")
    assert r.status_code == 401
