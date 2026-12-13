"""Viewer projection of independently bound external AZ-06 observations (#347)."""
from datetime import datetime, timedelta, timezone
import json
import threading

import pytest

from azazel_edge.integrations import az06_dashboard_advisory as legacy
from azazel_edge.integrations import az06_peer_observation as peer

NODE = "az06-test"


@pytest.fixture
def configured(monkeypatch, tmp_path):
    monkeypatch.setenv("AZ06_OBSERVATION_DIR", str(tmp_path))
    monkeypatch.setenv("AZ06_NODE_ID", NODE)
    return tmp_path


def observe(kind, payload, result, timestamp):
    peer.record_shadow_response(NODE, kind, payload, {
        "az06_node_id": NODE, "enforcement_applied": False, "authority": "descriptive_only",
        "status": "ok", "responded_at": timestamp.isoformat(), "result": result,
    })


def test_disabled_and_configured_without_records(monkeypatch, configured):
    assert peer.peer_status()["status"] == "unobserved"
    monkeypatch.delenv("AZ06_OBSERVATION_DIR")
    assert peer.peer_status()["status"] == "unconfigured"


def test_heartbeat_reconcile_expiry_and_failed_contact(configured):
    beat = datetime.now(timezone.utc)
    observe("heartbeat", {"edge_sequence": 1}, {"node_id": NODE, "edge_sequence": 1}, beat)
    assert peer.peer_status(now=beat)["status"] == "shadow"
    assert not peer.peer_status(now=beat)["live_confirmed"]
    assert peer.peer_status(now=beat + timedelta(seconds=90))["status"] == "shadow"
    assert peer.peer_status(now=beat + timedelta(seconds=91))["status"] == "stale"
    observe("reconcile", {}, {"node_id": NODE, "divergence": {"consistent": False}}, beat)
    assert peer.peer_status(now=beat)["status"] == "mismatch"
    observe("reconcile", {}, {"node_id": NODE, "divergence": {"consistent": True}}, beat)
    peer.record_shadow_failure(NODE, "heartbeat", "unreachable")
    assert peer.peer_status()["status"] == "unreachable"
    assert "observed_at" not in peer.peer_status()["heartbeat"]


def test_simulated_termination_is_historical_and_bound(configured):
    beat = datetime.now(timezone.utc)
    payload = {"environment_id": "env-1", "decision": {"decision_id": "d1"}}
    result = {"environment_id": "env-1", "decision_id": "d1", "status": "shadow_accepted",
              "simulated_state": "terminated", "live_execution": False, "enforcement_applied": False}
    observe("terminate", payload, result, beat)
    view = peer.peer_status(now=beat + timedelta(minutes=10))
    assert view["status"] == "unobserved"
    assert view["lifecycle"]["status"] == "shadow_terminated"
    assert view["lifecycle"]["decision_id"] == "d1"
    assert not view["live_confirmed"]
    observe("terminate", payload, dict(result, decision_id="elsewhere"), beat)
    assert peer.peer_status()["lifecycle"] == {"status": "invalid"}


def test_corrupt_or_mismatched_observations_are_never_live(configured):
    path = configured / "heartbeat.json"
    path.write_text("{")
    assert peer.peer_status()["status"] == "invalid"
    path.write_text(json.dumps({"schema": peer.SCHEMA, "kind": "heartbeat", "node_id": "other"}))
    assert peer.peer_status()["status"] == "mismatch"
    path.write_text("[" * 2049)
    assert peer.peer_status()["status"] == "invalid"
    assert not peer.peer_status()["live_confirmed"]


def test_authenticated_transport_records_verified_heartbeat_only(monkeypatch, configured):
    from azazel_edge import deception_shadow_client as shadow
    import io

    def answer(req, **kwargs):
        request = json.loads(req.data)
        data = {"schema_version": shadow.RESPONSE_SCHEMA, "az06_node_id": NODE, "authority": "descriptive_only",
                "enforcement_applied": False, "status": "ok", "request_id": request["request_id"],
                "responded_at": datetime.now(timezone.utc).isoformat(),
                "result": {"node_id": NODE, "edge_sequence": request["payload"]["edge_sequence"]}}
        data["signature"] = shadow._signature(data, b"fixture")
        return io.BytesIO(json.dumps(data).encode())

    monkeypatch.setattr(shadow.urllib.request, "urlopen", answer)
    client = shadow.Az06ShadowClient("http://example.invalid", transport_key=b"fixture",
                                    edge_node_id="edge-test", az06_node_id=NODE)
    client.heartbeat(1)
    assert peer.peer_status()["status"] == "shadow"
    client._key = b"different"
    with pytest.raises(shadow.ShadowTransportError):
        client.heartbeat(2)
    assert peer.peer_status()["status"] == "invalid"


def test_dashboard_advisory_never_waits_for_network(monkeypatch):
    started, release = threading.Event(), threading.Event()
    calls = []
    cache = legacy.AdvisoryCache()
    monkeypatch.setenv("AZ_KNOWLEDGE_BASE_URL", "http://example.invalid")

    def read(reader, environment):
        from azazel_edge.deception_effectiveness_client import AdvisoryReadResult
        calls.append(environment)
        started.set()
        assert release.wait(5)
        return AdvisoryReadResult(available=False, reason="unreachable", advisory=None)

    monkeypatch.setattr(legacy.EffectivenessAdvisoryReader, "get_advisory", read)
    try:
        assert cache.snapshot()["reason"] == "pending"
        assert started.wait(1)
        worker = cache.worker
        assert cache.snapshot()["reason"] == "pending"
        assert len(calls) == 1
    finally:
        release.set()
    worker.join(2)
    assert cache.snapshot()["reason"] == "unreachable"
    monkeypatch.delenv("AZ_KNOWLEDGE_BASE_URL")
    assert cache.snapshot()["reason"] == "unconfigured"
