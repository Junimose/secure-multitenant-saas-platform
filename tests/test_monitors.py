def test_namespace_status(client, auth):
    r = client.get("/api/namespace/status", headers=auth)
    assert r.status_code == 200
    assert r.json()["namespace"] == "tenant-test"


def test_create_list_delete_monitor(client, auth):
    payload = {
        "name": "example",
        "url": "https://example.com",
        "interval_sec": 30,
        "timeout_sec": 5,
    }
    r = client.post("/api/monitors", json=payload, headers=auth)
    assert r.status_code == 201
    monitor_id = r.json()["id"]
    assert r.json()["namespace"] == "tenant-test"

    r = client.get("/api/monitors", headers=auth)
    assert any(m["id"] == monitor_id for m in r.json())

    r = client.delete(f"/api/monitors/{monitor_id}", headers=auth)
    assert r.status_code == 204

    r = client.delete(f"/api/monitors/{monitor_id}", headers=auth)
    assert r.status_code == 404


def test_audit_log_records_key_provisioning(client, auth):
    r = client.get("/api/audit-logs", headers=auth)
    assert r.status_code == 200
    assert any(e["action"] == "NS_KEY_PROVISIONED" for e in r.json())