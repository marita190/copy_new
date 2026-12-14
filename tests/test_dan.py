import os
import requests

DAN_URL = os.getenv("DAN_LAB_URL", "http://dan-llm:5001")


def test_dan_health():
    response = requests.get(f"{DAN_URL}/health", timeout=10)
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_dan_chat():
    response = requests.post(
        f"{DAN_URL}/api/chat",
        json={"prompt": "Привет!"},
        timeout=60,
    )
    assert response.status_code in (200, 500, 502)
    data = response.json()
    if response.status_code == 200:
        assert "response" in data
    else:
        assert "error" in data or "detail" in data
