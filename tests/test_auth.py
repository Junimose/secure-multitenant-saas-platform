def test_missing_api_key_is_rejected(client):
    r = client.get("/api/monitors")
    assert r.status_code == 422


def test_wrong_api_key_is_rejected(client, api_key):
    r = client.get("/api/monitors", headers={"X-API-Key": "pg_wrong_key"})
    assert r.status_code == 401


def test_wrong_namespace_header_is_forbidden(client, api_key):
    r = client.get(
        "/api/monitors",
        headers={"X-API-Key": api_key, "X-Namespace": "tenant-other"},
    )
    assert r.status_code == 403