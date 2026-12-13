"""Read-only in-box OpenCanary status. An audit decision is not live execution."""

import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from azazel_edge.sensors import opencanary_status as oc
from azazel_edge_web import app as web

NOW = datetime(2026, 10, 1, tzinfo=timezone.utc)


def decision():
    return {
        "ok": True,
        "redirect": True,
        "control_mode": "opencanary_redirect",
        "target_ip": "192.0.2.14",
        "expires_at": NOW.isoformat(),
        "trace_id": "edge-decision-001",
        "evidence_ids": ["sensor-event-01"],
        "opencanary": {"config_path": "/private/example"},
        "applied": True,  # even this unauthenticated extra cannot assert live execution
    }


@pytest.mark.parametrize("milliseconds,status,ttl", [
    (-1, "unconfirmed", 1), (0, "expired", 0), (1, "expired", 0),
])
def test_expiry_and_reference_projection(tmp_path, milliseconds, status, ttl):
    path = tmp_path / "decision.json"
    payload = json.dumps(decision())
    path.write_text(payload)
    now = NOW + timedelta(milliseconds=milliseconds)
    result = oc.redirect_status(path, now=now)
    assert (result["status"], result["remaining_seconds"]) == (status, ttl)
    assert result["target_ip"] == "192.0.2.14"
    assert result["evidence_ids"] == ["sensor-event-01"]
    assert result["trace_id"] == "edge-decision-001"
    assert result["observed_at"] is None
    assert result["retrieved_at"] == now.isoformat()
    assert "private" not in json.dumps(result)
    assert path.read_text() == payload


@pytest.mark.parametrize("changes", [
    {"ok": 1}, {"redirect": 1}, {"expires_at": "2026-10-01"}, {"expires_at": []},
    {"target_ip": "not-an-address"}, {"trace_id": ""}, {"control_mode": "az06"},
    {"evidence_ids": "not-a-list"}, {"evidence_ids": [[]]},
])
def test_malformed_state_exposes_no_details(tmp_path, changes):
    path = tmp_path / "decision.json"
    path.write_text(json.dumps({**decision(), **changes}))
    result = oc.redirect_status(path)
    assert (result["status"], result["reason"]) == ("unknown", "invalid_record")
    assert result["trace_id"] is None and result["evidence_ids"] == []


def test_missing_invalid_and_unreadable_are_distinct(tmp_path, monkeypatch):
    path = tmp_path / "state"
    assert oc.redirect_status(path)["status"] == "standby"
    assert not path.exists()
    path.write_text('{"redirect":')
    assert oc.redirect_status(path)["reason"] == "invalid_record"
    path.write_text(" " * (oc.MAX_RECORD_BYTES + 1))
    assert oc.redirect_status(path)["reason"] == "invalid_record"
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    assert oc.redirect_status(fifo)["status"] == "unknown"

    def denied(_):
        raise PermissionError()

    monkeypatch.setattr(oc, "_decision_record", denied)
    assert oc.redirect_status(path)["reason"] == "permission_denied"


def test_viewer_endpoint_and_bundle_use_same_read_model(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    path.write_text(json.dumps(decision()))
    tokens = tmp_path / "tokens.json"
    tokens.write_text(json.dumps({"tokens": [{"token": "view", "role": "viewer"}]}))
    monkeypatch.setattr(web, "AUTH_TOKENS_FILE", tokens)
    monkeypatch.setattr(web, "AUTH_FAIL_OPEN", False)
    monkeypatch.setattr(web, "_mattermost_ping", lambda: (False, {}))
    monkeypatch.setattr(web, "redirect_status", lambda: oc.redirect_status(path, now=NOW))
    client = web.app.test_client()
    url = "/api/opencanary/redirect-status"
    assert client.get(url).status_code == 403
    headers = {"X-Auth-Token": "view"}
    assert client.post(url, headers=headers).status_code == 405
    response = client.get(url, headers=headers)
    assert response.status_code == 200
    bundle = client.get("/api/dashboard/bundle", headers=headers)
    assert bundle.status_code == 200
    assert response.get_json() == bundle.get_json()["opencanary_redirect"] == oc.redirect_status(path, now=NOW)
