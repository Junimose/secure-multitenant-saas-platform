import os
import tempfile
from pathlib import Path

import pytest

# main.py reads these and creates its tables at import time,
# so they must be set BEFORE "import main".
TEST_NAMESPACE = "tenant-test"
_db_dir = tempfile.mkdtemp(prefix="tenantguard-test-")
os.environ["TENANT_NAMESPACE"] = TEST_NAMESPACE
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_db_dir, 'test.db').as_posix()}"
os.environ.pop("NS_API_KEY_HASH", None)

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402


@pytest.fixture(scope="session")
def client():
    # Not used as a context manager, so the background scheduler never starts.
    return TestClient(main.app)


@pytest.fixture(autouse=True)
def no_network_probes(monkeypatch):
    # Creating a monitor schedules a real probe. Replace it with a no-op.
    async def _noop(monitor_id):
        return None

    monkeypatch.setattr(main, "execute_probe", _noop)


@pytest.fixture(scope="session")
def api_key(client):
    r = client.post("/api/namespace/init", json={"namespace": TEST_NAMESPACE})
    assert r.status_code == 201
    return r.json()["api_key"]


@pytest.fixture
def auth(api_key):
    return {"X-API-Key": api_key}