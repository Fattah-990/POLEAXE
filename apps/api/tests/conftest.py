import pytest
from app.core.config import settings


@pytest.fixture(autouse=True)
def _isolate_test_state(monkeypatch, request):
    monkeypatch.setattr(settings, "COOKIE_SECURE", False, raising=False)
    name = request.node.name.lower()
    if not any(k in name for k in ("rate_limit", "throttle", "brute")):
        monkeypatch.setattr(settings, "AUTH_RATE_LIMIT_MAX_ATTEMPTS", 1000, raising=False)
