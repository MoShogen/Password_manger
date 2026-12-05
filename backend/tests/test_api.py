from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_health_endpoint():
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

def test_vault_requires_authenticated_session():
    response = client.get("/api/v1/vault")
    assert response.status_code == 401

def test_me_requires_authenticated_session():
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401
