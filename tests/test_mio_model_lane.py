from __future__ import annotations

import copy
import time

import pytest

from azazel_edge_ai.mio_model_lane import LiveMioModelLane, bounded_truncated_count, bounded_usage

_EVENT_KEY = "a1b2c3d4e5f60718293a4b5c"


def _fast(generation="7", trace_id="trace-abc", *, mio_trace_id=None, frame_id="frame-abc"):
    """A complete fast envelope whose handoff_binding is the producer's valid same-envelope binding."""
    return {
        "status": "complete", "generation": generation, "is_current": True,
        "trace_id": trace_id, "knowledge": {"status": "absent"},
        "edge_event": {"action": "notify", "mode": "dry_run", "result": "planned_not_applied",
                       "trace_id": trace_id},
        "source_context": {"event_key": _EVENT_KEY},
        "handoff_binding": {"status": "matched", "valid": True, "generation": generation,
            "event_key": _EVENT_KEY, "edge_trace_id": trace_id, "edge_action": "notify",
            "edge_mode": "dry_run", "edge_result": "planned_not_applied",
            "mio_trace_id": mio_trace_id or trace_id, "frame_id": frame_id},
        "advisory": {"trace_id": mio_trace_id or trace_id, "frame_id": frame_id, "summary": "Static summary",
                     "hypotheses": [{"statement": "possible probe"}],
                     "next_checks": [{"check": "review logs"}]},
    }


def _wait(lane, status, timeout=1.0):
    deadline = time.monotonic() + timeout
    result = lane.snapshot()
    while time.monotonic() < deadline and result["status"] != status:
        time.sleep(0.01)
        result = lane.snapshot()
    return result


def test_model_lane_keeps_queue_full_degraded_when_both_nonblocking_puts_fail(monkeypatch):
    import queue

    lane = LiveMioModelLane(enabled=True, analyze=lambda payload, remaining: {}, fast_snapshot=_fast)
    attempts = []

    def full(_item):
        attempts.append(True)
        raise queue.Full

    monkeypatch.setattr(lane._queue, "put_nowait", full)
    result = lane.submit("7", "trace-abc")
    assert len(attempts) == 2
    assert result["status"] == "degraded"
    assert result["reason"] == "queue_full"
    assert result["generation"] == "1"
    assert result["trace_id"] == "trace-abc"


def test_model_lane_is_opt_in_and_skip_does_not_call_transport():
    calls = []
    lane = LiveMioModelLane(enabled=False, analyze=lambda payload, remaining: calls.append(payload), fast_snapshot=_fast)
    assert lane.submit("7", "trace-abc")["status"] == "disabled"
    assert calls == []
    enabled = LiveMioModelLane(enabled=True, analyze=lambda payload, remaining: calls.append(payload) or {}, fast_snapshot=_fast)
    assert enabled.submit("7", "trace-abc", skip_reason="legacy_llm_already_routed")["reason"] == "legacy_llm_already_routed"
    assert calls == []



def _run_snapshot_worker(monkeypatch, lane, *, polls=5, knowledge_snapshot=None):
    from pathlib import Path
    from azazel_edge_ai import agent

    class StopAfterPolls:
        def __init__(self):
            self.calls = 0

        def wait(self, _timeout):
            self.calls += 1
            return self.calls >= polls

    if knowledge_snapshot is None:
        # Neutral Knowledge lane: no generation, so it never triggers a refresh.
        knowledge_snapshot = lambda: {"generation": "", "status": "absent"}  # noqa: E731
    refreshed = []
    monkeypatch.setattr(agent, "LIVE_MIO_MODEL_LANE", lane)
    monkeypatch.setattr(agent, "LIVE_MIO_KNOWLEDGE_LANE", type("Knowledge", (), {
        "snapshot": staticmethod(knowledge_snapshot)
    })())
    monkeypatch.setattr(agent, "LIVE_MIO_AUXILIARY", type("Aux", (), {
        "snapshot": staticmethod(lambda: {"generation": 0, "status": "starting"})
    })())
    monkeypatch.setattr(agent, "_MIO_SNAPSHOT_STOP", StopAfterPolls())
    monkeypatch.setattr(agent, "ADVISORY_PATH", Path("/path/that/does/not/exist/advisory.json"))
    monkeypatch.setattr(agent, "_update_ui_snapshot", lambda advisory, **kwargs: refreshed.append((advisory, kwargs)))
    agent._mio_snapshot_worker()
    return refreshed


def test_snapshot_worker_ignores_repeated_immediate_default_off_submissions(monkeypatch):
    lane = LiveMioModelLane(enabled=False, analyze=lambda payload, remaining: {}, fast_snapshot=_fast)
    for index in range(5):
        assert lane.submit(str(index), f"trace-{index}")["status"] == "disabled"
    assert lane.completed_async_generation() == ""

    assert _run_snapshot_worker(monkeypatch, lane) == []


def test_snapshot_worker_does_not_refresh_for_default_off_lane_at_startup(monkeypatch):
    lane = LiveMioModelLane(enabled=False, analyze=lambda payload, remaining: {}, fast_snapshot=_fast)
    assert lane.completed_async_generation() == ""

    assert _run_snapshot_worker(monkeypatch, lane) == []


def test_snapshot_worker_refreshes_for_terminal_knowledge_generation(monkeypatch):
    lane = LiveMioModelLane(enabled=False, analyze=lambda payload, remaining: {}, fast_snapshot=_fast)

    refreshed = _run_snapshot_worker(
        monkeypatch, lane,
        knowledge_snapshot=lambda: {"generation": "2", "status": "projected"},
    )
    assert len(refreshed) == 1
    assert refreshed[0][1] == {"count_suricata": False}


def test_snapshot_worker_refreshes_once_for_async_result_completed_before_first_poll(monkeypatch):
    lane = LiveMioModelLane(
        enabled=True,
        analyze=lambda payload, remaining: {
            "summary": "measured", "outcome": "completed", "mio_state": "complete",
            "generation_method": "model", "frame_id": "frame-abc", "trace_id": "trace-abc",
            "truncated_count": 0,
        },
        fast_snapshot=_fast,
        frame_snapshot=lambda generation: {"frame_id": "frame-abc", "trace_id": "trace-abc",
                                           "evidence_refs": []},
    )
    lane.submit("7", "trace-abc")
    lane._queue.join()
    assert lane.snapshot()["status"] == "complete"
    assert lane.completed_async_generation() == "1"

    refreshed = _run_snapshot_worker(monkeypatch, lane)
    assert len(refreshed) == 1
    assert refreshed[0][1] == {"count_suricata": False}


def test_model_lane_waits_for_fast_generation_and_exposes_only_bounded_measurements():
    calls = []
    lane = LiveMioModelLane(enabled=True, analyze=lambda payload, remaining: calls.append(payload) or {
        "summary": "measured summary", "uncertainties": ["unknown context"], "confidence": 0.7,
        "model": "qwen3.5:2b", "duration_ms": 44, "load_duration_ms": 12,
        "prompt_tokens": 20, "completion_tokens": 9, "outcome": "completed",
        "mio_state": "complete", "generation_method": "model", "truncated_count": 0,
        "frame_id": "frame-abc", "trace_id": "trace-abc",
    }, fast_snapshot=_fast, frame_snapshot=lambda generation: {
        "frame_id": "frame-abc", "trace_id": "trace-abc", "evidence_refs": ["suricata_sid:1"]})
    lane.submit("7", "trace-abc")
    result = _wait(lane, "complete")
    assert result["summary"] == "measured summary"
    assert result["trace_id"] == "trace-abc"
    assert result["fast_generation"] == "7"
    assert result["authority"] == "read_only_advisory"
    assert result["model"] == "qwen3.5:2b"
    assert result["prompt_tokens"] == 20 and result["completion_tokens"] == 9
    assert calls == [{"frame_id": "frame-abc", "trace_id": "trace-abc", "evidence_refs": ["suricata_sid:1"]}]
    assert lane.diagnostics()[0]["outcome"] == "completed"
    assert "static_summary" not in str(lane.diagnostics())
    assert "measured summary" not in str(lane.diagnostics())


def test_model_lane_discards_fast_result_from_a_superseded_generation():
    calls = []
    lane = LiveMioModelLane(enabled=True, analyze=lambda payload, remaining: calls.append(payload) or {},
                            fast_snapshot=lambda: _fast("8"))
    lane.submit("7", "trace-old")
    result = _wait(lane, "degraded")
    assert result["reason"] == "fast_result_unavailable"
    assert calls == []


def test_slow_result_audit_does_not_hold_lane_lock_or_publish_after_supersede():
    import threading

    audit_entered = threading.Event()
    release_first_audit = threading.Event()
    second_analysis_entered = threading.Event()
    release_second_analysis = threading.Event()
    audit_results = []
    analysis_count = 0

    def analyze(payload, _remaining):
        nonlocal analysis_count
        analysis_count += 1
        if analysis_count == 2:
            second_analysis_entered.set()
            assert release_second_analysis.wait(1)
        return {
            "summary": "bounded advisory", "model": "fixture", "frame_id": payload["frame_id"],
            "trace_id": payload["trace_id"], "mio_state": "complete",
            "generation_method": "model", "outcome": "completed", "truncated_count": 0,
        }

    def audit(_trace_id, result):
        audit_results.append(dict(result))
        if len(audit_results) == 1:
            audit_entered.set()
            assert release_first_audit.wait(1)

    lane = LiveMioModelLane(
        enabled=True,
        analyze=analyze,
        fast_snapshot=_fast,
        frame_snapshot=lambda _generation: {
            "frame_id": "frame-abc", "trace_id": "trace-abc", "evidence_refs": [],
        },
        audit_result=audit,
    )
    lane.submit("7", "trace-abc")
    assert audit_entered.wait(1)

    started = time.monotonic()
    queued = lane.submit("7", "trace-abc")
    submit_elapsed = time.monotonic() - started
    assert submit_elapsed < 0.1
    assert queued["status"] == "queued" and queued["generation"] == "2"
    release_first_audit.set()

    assert second_analysis_entered.wait(1)
    # The first result was audited while it was current, but never became the
    # visible result after submit() advanced the lane generation.
    current = lane.snapshot()
    assert current["status"] == "queued" and current["generation"] == "2"
    assert audit_results[0]["status"] == "complete"
    release_second_analysis.set()
    result = _wait(lane, "complete")
    assert result["generation"] == "2"


def test_model_lane_rejects_completed_fast_snapshot_without_explicit_current_marker():
    calls = {"authorize": [], "analyze": [], "audit": []}
    fast = _fast()
    fast.pop("is_current")
    lane = LiveMioModelLane(enabled=True,
        analyze=lambda payload, remaining: calls["analyze"].append(payload) or {},
        fast_snapshot=lambda: fast,
        authorize=lambda payload: calls["authorize"].append(payload) or (True, "allowed"),
        audit_result=lambda trace_id, result: calls["audit"].append(trace_id))
    lane.submit("7", "trace-abc")
    result = _wait(lane, "degraded")
    assert result["reason"] == "fast_result_unavailable"
    assert calls == {"authorize": [], "analyze": [], "audit": []}


def test_model_lane_rejects_frame_snapshot_not_bound_to_verified_advisory():
    authorized, analyzed, audited = [], [], []
    lane = LiveMioModelLane(enabled=True,
        analyze=lambda payload, remaining: analyzed.append(payload) or {},
        fast_snapshot=_fast,
        frame_snapshot=lambda generation: {"frame_id": "other-frame", "trace_id": "trace-abc"},
        authorize=lambda payload: authorized.append(payload) or (True, "allowed"),
        audit_result=lambda trace_id, result: audited.append((trace_id, result)))
    lane.submit("7", "trace-abc")
    result = _wait(lane, "degraded")
    assert result["reason"] == "frame_binding_rejected"
    assert len(authorized) == 1
    assert analyzed == [] and audited == []


@pytest.mark.parametrize("identity,binding_key", [("frame_id", "frame_id"), ("trace_id", "mio_trace_id")])
def test_model_lane_rejects_matching_but_missing_correlation_identity(identity, binding_key):
    fast = _fast()
    fast["advisory"][identity] = None
    fast["handoff_binding"][binding_key] = None
    calls = {"analyze": [], "audit": []}
    frame = {"frame_id": "frame-abc", "trace_id": "trace-abc"}
    frame[identity] = None
    lane = LiveMioModelLane(enabled=True,
        analyze=lambda payload, remaining: calls["analyze"].append(payload) or {},
        fast_snapshot=lambda: fast,
        frame_snapshot=lambda generation: frame,
        audit_result=lambda trace_id, result: calls["audit"].append((trace_id, result)))

    lane.submit("7", "trace-abc")
    result = _wait(lane, "degraded")

    assert result["reason"] == "frame_binding_rejected"
    assert calls == {"analyze": [], "audit": []}


def test_model_lane_retains_bounded_usage_when_analyzed_frame_binding_is_rejected():
    audited = []
    def analyzed(_frame, _remaining):
        time.sleep(0.005)
        return {
            "frame_id": "wrong-frame", "trace_id": "trace-abc", "model": "qwen3.5:0.8b",
            "request_count": 2, "metered_request_count": 1,
            "prompt_tokens": 37, "completion_tokens": 11, "load_duration_ms": 5,
            "truncated_count": 1,
            "call_timings": [{"task": "recommend", "elapsed_ns": 1234, "outcome": "failure",
                              "prompt": "private"}],
            "summary": "private completion", "unknowns": ["private unknown"],
        }
    lane = LiveMioModelLane(enabled=True,
        analyze=analyzed,
        fast_snapshot=_fast,
        frame_snapshot=lambda _generation: {"frame_id": "frame-abc", "trace_id": "trace-abc"},
        audit_result=lambda _trace, result: audited.append(result))

    lane.submit("7", "trace-abc")
    result = _wait(lane, "degraded")

    assert result["reason"] == "frame_binding_rejected"
    assert result["status"] == "degraded"
    assert result["request_count"] == 2 and result["metered_request_count"] == 1
    assert result["prompt_tokens"] == 37 and result["completion_tokens"] == 11
    assert result["load_duration_ms"] == 5 and 0 < result["duration_ms"] <= 600_000
    assert result["call_timings"] == [{"task": "recommend", "elapsed_ns": 1234, "outcome": "failure"}]
    assert result["truncated_count"] == 1 and result["usage_status"] == "partial"
    assert "unknowns" not in result
    for key in ("summary", "hypotheses", "next_checks", "uncertainties", "frame_id", "frame_trace_id"):
        assert result.get(key, "") in ("", [])
    assert result["model"] == "qwen3.5:0.8b"
    import json
    assert "private" not in json.dumps(result)
    assert len(audited) == 1
    assert audited[0]["reason"] == result["reason"]
    assert audited[0]["call_timings"] == result["call_timings"]
    assert audited[0]["prompt_tokens"] == result["prompt_tokens"]
    assert "private" not in json.dumps(audited[0])


@pytest.mark.parametrize("identity", ["frame_id", "trace_id"])
@pytest.mark.parametrize("invalid_value", [None, ""])
def test_analyzed_result_with_missing_or_empty_correlation_id_is_degraded(identity, invalid_value):
    analyzed_result = {"frame_id": "frame-abc", "trace_id": "trace-abc",
                       "summary": "must not be adopted", "outcome": "completed",
                       "mio_state": "complete", "generation_method": "model"}
    analyzed_result[identity] = invalid_value
    audited = []
    lane = LiveMioModelLane(enabled=True,
        analyze=lambda _payload, _remaining: analyzed_result,
        fast_snapshot=_fast,
        frame_snapshot=lambda _generation: {"frame_id": "frame-abc", "trace_id": "trace-abc"},
        audit_result=lambda trace_id, result: audited.append((trace_id, result)))

    lane.submit("7", "trace-abc")
    result = _wait(lane, "degraded")

    assert result["reason"] == "frame_binding_rejected"
    assert result["summary"] == ""
    assert audited and audited[0][1]["reason"] == "frame_binding_rejected"


def test_frame_binding_rejection_usage_matches_normal_token_caps():
    lane = LiveMioModelLane(enabled=True,
        analyze=lambda _frame, _remaining: {
            "frame_id": "wrong-frame", "trace_id": "trace-abc", "model": "fixture",
            "request_count": 1, "metered_request_count": 1,
            "prompt_tokens": 150_000, "completion_tokens": 120_000,
            "truncated_count": 0,
        },
        fast_snapshot=_fast,
        frame_snapshot=lambda _generation: {"frame_id": "frame-abc", "trace_id": "trace-abc"})

    lane.submit("7", "trace-abc")
    result = _wait(lane, "degraded")

    assert result["reason"] == "frame_binding_rejected"
    assert result["prompt_tokens"] == 100_000
    assert result["completion_tokens"] == 100_000


def _unbound(mutate):
    fast = _fast()
    mutate(fast)
    return fast


def _without_binding(fast):
    fast.pop("handoff_binding")


def _invalid_marker(fast):
    fast["handoff_binding"]["valid"] = False


def _string_marker(fast):
    fast["handoff_binding"]["valid"] = "True"


def _missing_marker(fast):
    fast["handoff_binding"].pop("valid")


def _edge_trace_mismatch(fast):
    fast["handoff_binding"]["edge_trace_id"] = "other-trace"


def _mio_frame_mismatch(fast):
    fast["handoff_binding"]["frame_id"] = "frame-other"


def _reduced_binding(fast):
    fast["handoff_binding"] = {"valid": True}


@pytest.mark.parametrize("mutate", [_without_binding, _invalid_marker, _string_marker,
    _missing_marker, _edge_trace_mismatch, _mio_frame_mismatch, _reduced_binding])
def test_unbound_or_reduced_fast_envelope_never_reaches_authorize_analyze_or_audit(mutate):
    calls = {"authorize": [], "analyze": [], "audit": []}
    fast = _unbound(mutate)
    lane = LiveMioModelLane(enabled=True,
        analyze=lambda payload, remaining: calls["analyze"].append(payload) or {"summary": "must not surface"},
        fast_snapshot=lambda: copy.deepcopy(fast),
        frame_snapshot=lambda generation: {"frame_id": "frame-abc", "trace_id": "trace-abc"},
        authorize=lambda payload: calls["authorize"].append(payload) or (True, ""),
        audit_result=lambda trace_id, result: calls["audit"].append(trace_id))
    lane.submit("7", "trace-abc")
    result = _wait(lane, "degraded")
    assert result["reason"] == "fast_binding_unverified"
    assert result["summary"] == ""
    assert calls == {"authorize": [], "analyze": [], "audit": []}


def test_matching_fast_envelope_proceeds_through_authorize_analyze_and_audit():
    calls = {"authorize": 0, "analyze": 0, "audit": []}
    lane = LiveMioModelLane(enabled=True,
        analyze=lambda payload, remaining: calls.__setitem__("analyze", calls["analyze"] + 1) or {"summary": ""},
        fast_snapshot=_fast,
        frame_snapshot=lambda generation: {"frame_id": "frame-abc", "trace_id": "trace-abc"},
        authorize=lambda payload: calls.__setitem__("authorize", calls["authorize"] + 1) or (True, ""),
        audit_result=lambda trace_id, result: calls["audit"].append(trace_id))
    lane.submit("7", "trace-abc")
    _wait(lane, "degraded")
    assert calls["authorize"] == 1 and calls["analyze"] == 1
    assert calls["audit"] == ["trace-abc"]


def test_model_error_is_degraded_without_persisting_raw_exception_text():
    def fail(payload, remaining):
        raise RuntimeError("private completion and prompt content")
    lane = LiveMioModelLane(enabled=True, analyze=fail, fast_snapshot=_fast)
    lane.submit("7", "trace-abc")
    result = _wait(lane, "degraded")
    assert result["reason"] == "model_error"
    assert "private completion" not in str(result)
    assert "private completion" not in str(lane.diagnostics())


def test_validation_rejection_enum_is_allowlisted_bounded_and_does_not_promote_rejected_fields():
    secret = "private rejected statement / frame-ref-secret"
    lane = LiveMioModelLane(enabled=True, analyze=lambda payload, remaining: {
        "summary": "", "outcome": "degraded", "mio_state": "validation_rejected",
        "generation_method": "deterministic", "validation_rejection": "validation_rejected",
        "hypotheses": [{"hypothesis_alternative_id": secret, "frame_refs": [secret]}],
        "errors": [secret], "trace": [secret], "frame_id": "frame-abc", "trace_id": "trace-abc",
    }, fast_snapshot=_fast, frame_snapshot=lambda generation: {
        "frame_id": "frame-abc", "trace_id": "trace-abc", "evidence_refs": ["suricata_sid:1"]})
    lane.submit("7", "trace-abc")
    result = _wait(lane, "degraded")
    assert result["validation_rejection"] == "validation_rejected"
    assert result["hypotheses"] == []
    assert secret not in str(result)
    assert secret not in str(lane.diagnostics())


def test_validation_rejection_enum_rejects_unrecognized_values():
    lane = LiveMioModelLane(enabled=True, analyze=lambda payload, remaining: {
        "outcome": "degraded", "mio_state": "validation_rejected",
        "generation_method": "deterministic", "validation_rejection": "private-id-123",
        "frame_id": "frame-abc", "trace_id": "trace-abc",
    }, fast_snapshot=_fast, frame_snapshot=lambda generation: {
        "frame_id": "frame-abc", "trace_id": "trace-abc", "evidence_refs": ["suricata_sid:1"]})
    lane.submit("7", "trace-abc")
    assert _wait(lane, "degraded")["validation_rejection"] == ""


def test_core_state_maps_only_to_fixed_validation_rejection_enum():
    from azazel_edge_ai.agent import _mio_validation_rejection_code

    assert _mio_validation_rejection_code("validation_rejected") == "validation_rejected"
    assert _mio_validation_rejection_code("complete") == ""
    assert _mio_validation_rejection_code("validation_rejected:private-id") == ""
    assert _mio_validation_rejection_code(["validation_rejected"]) == ""


def test_model_transport_reuses_existing_edge_ollama_parser_and_usage_metadata(monkeypatch):
    import json
    from azazel_edge_ai import agent

    observed = {}
    data = {
        "model": "qwen3.5:2b", "load_duration": 12_000_000,
        "prompt_eval_count": 18, "eval_count": 7,
        "message": {"content": json.dumps({"summary": "synthetic", "uncertainties": [], "confidence": 0.5})},
    }
    monkeypatch.setattr(agent, "_llm_endpoint_target", lambda: ("http", "127.0.0.1", ("127.0.0.1",), 11434, ""))
    def fake_post(target, path, body, timeout_sec, deadline_monotonic=None):
        observed.update(target=target, path=path, timeout=timeout_sec, deadline=deadline_monotonic)
        return json.dumps(data).encode()
    monkeypatch.setattr(agent, "_post_to_llm_endpoint", fake_post)
    deadline = time.monotonic() + 2
    result = agent._ollama_chat(
        {"static_summary": "synthetic only"}, model="qwen3.5:2b", prompt_system="read-only",
        required_keys=("summary", "uncertainties", "confidence"), return_metadata=True,
        deadline_monotonic=deadline,
    )
    assert observed["path"] == "/api/chat"
    assert observed["deadline"] == deadline
    assert result["parsed"]["summary"] == "synthetic"
    assert result["model"] == "qwen3.5:2b"
    assert result["load_duration_ms"] == 12
    assert result["prompt_tokens"] == 18 and result["completion_tokens"] == 7


@pytest.mark.parametrize("audit", ["disabled", "enabled", "unwritable"])
def test_shared_core_transport_compiles_task_schema_and_rejects_invalid_model_result(monkeypatch, tmp_path, audit):
    import pytest
    from azazel_edge_ai import agent

    import json
    from azazel_edge.audit import governed_mio_trace as governed_trace
    from azazel_edge_ai.mio_model_lane import MioModelFailure

    path = tmp_path / "trace.jsonl"
    config = tmp_path / "audit.json"
    config.write_text(json.dumps({"schema": "mio.trace_audit_config.v1",
                                  "enabled": audit != "disabled", "path": str(path)}))
    worker = governed_trace._worker
    monkeypatch.setattr(governed_trace, "_worker", lambda _: worker(str(config)))
    if audit == "unwritable":
        path.mkdir()

    observed = []
    def fake_chat(payload, **kwargs):
        observed.append(kwargs)
        return {"parsed": {}, "model": "fixture", "load_duration_ms": 1,
                "prompt_tokens": 2, "completion_tokens": 3}
    monkeypatch.setattr(agent, "_ollama_chat", fake_chat)
    frame = {
        "schema_version": "mio.situation_frame.v2", "frame_id": "frame-current",
        "trace_id": "trace-current", "created_at": "2026-11-01T00:00:00Z",
        "mission": "Provide a read-only explanation of this accepted Edge event.",
        "current_defensive_state": "NOTIFY", "threat_level": "HIGH",
        "noc_summary": "No NOC evaluation supplied to this bounded live adapter.",
        "soc_summary": "Edge tactical scorer derived risk score: 72",
        "known_facts": ["Observed Suricata SID: 42"], "unknowns": ["LIVE_ADAPTER_CONTEXT_LIMITED"],
        "contradictions": [], "evidence_refs": ["suricata_sid:42"], "knowledge_refs": [],
        "knowledge_status": "not_provided", "deception_status": "not_provided",
        "provenance": {"known_facts": ["caller"], "evidence_refs": ["caller"]},
        "freshness_seconds": 0, "truncated": False, "actors": [], "actions": [],
        "deception_context": None,
    }
    if audit == "unwritable":
        with pytest.raises(MioModelFailure) as failure:
            agent._analyze_mio_fast_result(frame, 1.0)
        assert failure.value.reason == "mio_trace_audit_unavailable"
        return
    result = agent._analyze_mio_fast_result(frame, 1.0)
    if audit == "enabled":
        record = json.loads(path.read_text())
        assert record["epoch"] == 1 and record["terminal_state"] == "validation_rejected"
        assert record["edge_decision_ref"] is None
        assert "Observed Suricata" not in path.read_text()
        worker.cache_clear()
        assert worker(str(config))[0].epoch == 2
    else:
        assert not path.exists()
    assert result["outcome"] == "degraded"
    assert result["validation_diagnostic"] == {
        "stage": "generate_hypotheses", "rejection_class": "alternative_slots"}
    assert result["request_count"] == 1
    assert result["metered_request_count"] == 0
    assert result["unknown_usage_request_count"] == 1
    assert observed and observed[0]["response_schema"]
    assert observed[0]["strict_object_decode"] is True
    assert observed[0]["user_content"].startswith("TRUSTED_CONTROL\n")
    assert "suricata_sid:42" in observed[0]["user_content"]


def test_unexpected_frame_extension_never_reaches_model_prompt(monkeypatch):
    import json
    import pytest
    from azazel_edge_ai import agent

    frame = {
        "schema_version": "mio.situation_frame.v2", "frame_id": "frame-current",
        "trace_id": "trace-current", "created_at": "2026-11-01T00:00:00Z",
        "mission": "Provide a read-only explanation of this accepted Edge event.",
        "current_defensive_state": "NOTIFY", "threat_level": "HIGH",
        "noc_summary": "No NOC evaluation supplied to this bounded live adapter.",
        "soc_summary": "Observed authentication login failures",
        "known_facts": ["Observed Suricata SID: 42"], "unknowns": ["LIVE_ADAPTER_CONTEXT_LIMITED"],
        "contradictions": [], "evidence_refs": ["suricata_sid:42"], "knowledge_refs": [],
        "knowledge_status": "not_provided", "deception_status": "not_provided",
        "provenance": {"known_facts": ["caller"], "evidence_refs": ["caller"]},
        "freshness_seconds": 0, "truncated": False, "actors": [], "actions": [],
        "deception_context": None,
    }
    sentinel_ioc = "198.51.100.200"
    sentinel_feed = "sentinel_feed_zq"
    sentinel_token = "rcpt_tok_sentinel_zq91"
    captured = []
    def hypothesis(hid, alternative, statement):
        return {"hypothesis_id": hid, "hypothesis_alternative_id": alternative,
                "statement": statement, "status": "proposed",
                "supporting_evidence_refs": ["suricata_sid:42"],
                "contradicting_evidence_refs": [], "assumptions": [],
                "falsification_conditions": ["new evidence contradicts this"],
                "expected_observations": [], "missing_evidence": []}
    responses = {
        "generate_hypotheses": {"hypotheses": [
            hypothesis("h1", "credential_attack", "Possible credential attack"),
            hypothesis("h2", "misconfigured_automation", "Possible benign automation")]},
        "identify_evidence_gaps": {"evidence_gaps": []},
        "recommend": {"summary": "Review the observation", "recommended_action": "OBSERVE",
                      "rationale": "One alert is limited evidence.",
                      "evidence_refs": ["suricata_sid:42"], "limitations": ["Intent unknown."]},
    }
    def fake_chat(_payload, **kwargs):
        captured.append(kwargs["user_content"])
        control = kwargs["user_content"].split("TRUSTED_CONTROL\n", 1)[1].split(
            "\nEND_TRUSTED_CONTROL", 1)[0]
        task = json.loads(control)["task"]
        return {"parsed": responses[task], "model": "fixture-model", "load_duration_ms": 7,
                "prompt_tokens": 11, "completion_tokens": 5}
    monkeypatch.setattr(agent, "_ollama_chat", fake_chat)

    # Control: the unmodified frame reaches the model, so the prompt capture is live.
    agent._analyze_mio_fast_result(frame, 1.0)
    assert captured and all("suricata_sid:42" in prompt for prompt in captured)
    control_count = len(captured)

    # Extension carrying raw Knowledge receipt/context sentinels: the closed frame
    # key set must reject it before any model prompt is compiled.
    extended = dict(frame, knowledge_receipt={
        "ioc": sentinel_ioc, "feed": sentinel_feed, "receipt_token": sentinel_token})
    with pytest.raises(ValueError, match="invalid_situation_frame_payload"):
        agent._analyze_mio_fast_result(extended, 1.0)
    assert len(captured) == control_count


def test_valid_fake_transport_runs_full_shared_core_and_lane_preserves_validation_metrics(monkeypatch, tmp_path):
    import json
    from azazel_edge_ai import agent

    from azazel_edge.audit import governed_mio_trace as governed_trace
    from azazel_edge.mio.trace_export import export_incident

    path = tmp_path / "reasoning.jsonl"
    config = tmp_path / "enabled.json"
    config.write_text(json.dumps({"schema": "mio.trace_audit_config.v1",
                                  "enabled": True, "path": str(path)}))
    worker = governed_trace._worker
    monkeypatch.setattr(governed_trace, "_worker", lambda _: worker(str(config)))

    frame = {
        "schema_version": "mio.situation_frame.v2", "frame_id": "frame-1",
        "trace_id": "trace-1", "created_at": "2026-11-01T00:00:00Z",
        "mission": "Provide a read-only explanation of this accepted Edge event.",
        "current_defensive_state": "NOTIFY", "threat_level": "HIGH",
        "noc_summary": "No NOC evaluation supplied to this bounded live adapter.",
        "soc_summary": "Observed authentication login failures",
        "known_facts": ["Observed Suricata SID: 42"], "unknowns": ["LIVE_ADAPTER_CONTEXT_LIMITED"],
        "contradictions": [], "evidence_refs": ["suricata_sid:42"], "knowledge_refs": [],
        "knowledge_status": "not_provided", "deception_status": "not_provided",
        "provenance": {"known_facts": ["caller"], "evidence_refs": ["caller"]},
        "freshness_seconds": 0, "truncated": False, "actors": [], "actions": [],
        "deception_context": None,
    }
    calls = []
    def hypothesis(hid, alternative, statement):
        return {"hypothesis_id": hid, "hypothesis_alternative_id": alternative,
                "statement": statement, "status": "proposed",
                "supporting_evidence_refs": ["suricata_sid:42"],
                "contradicting_evidence_refs": [], "assumptions": [],
                "falsification_conditions": ["new evidence contradicts this"],
                "expected_observations": [], "missing_evidence": []}
    responses = {
        "generate_hypotheses": {"hypotheses": [
            hypothesis("h1", "credential_attack", "Possible credential attack"),
            hypothesis("h2", "misconfigured_automation", "Possible benign automation")]},
        "identify_evidence_gaps": {"evidence_gaps": []},
        "recommend": {"summary": "Review the observation", "recommended_action": "OBSERVE",
                      "rationale": "One alert is limited evidence.",
                      "evidence_refs": ["suricata_sid:42"], "limitations": ["Intent unknown."]},
    }
    def fake_chat(_payload, **kwargs):
        control = kwargs["user_content"].split("TRUSTED_CONTROL\n", 1)[1].split(
            "\nEND_TRUSTED_CONTROL", 1)[0]
        task = json.loads(control)["task"]
        calls.append((task, kwargs["response_schema"], kwargs["strict_object_decode"],
                      kwargs["num_predict"], kwargs["prompt_system"]))
        kwargs["metadata_callback"]({"model": "fixture-model", "load_duration_ms": 7,
                                     "prompt_tokens": 11, "completion_tokens": 5,
                                     "done_reason": "stop"})
        return {"parsed": responses[task], "model": "fixture-model", "load_duration_ms": 7,
                "prompt_tokens": 11, "completion_tokens": 5}
    monkeypatch.setattr(agent, "_ollama_chat", fake_chat)

    audit_records = []
    class Governance:
        def record_structured_result(self, **kwargs):
            audit_records.append(kwargs)
            return True
    monkeypatch.setattr(agent, "AI_GOVERNANCE", Governance())
    lane = LiveMioModelLane(enabled=True, analyze=agent._governed_mio_model_analyze,
        fast_snapshot=lambda: _fast("19", "external-trace", mio_trace_id="trace-1", frame_id="frame-1"),
        frame_snapshot=lambda generation: frame)
    lane.submit("19", "external-trace")
    result = _wait(lane, "complete")

    records = export_incident(str(path), trace_id="trace-1")["records"]
    assert len(records) == 1
    assert records[0]["terminal_state"] == "complete"
    assert records[0]["cycle_status"] == "prepublication"
    assert records[0]["recommendation"]["evidence_refs"] == ["suricata_sid:42"]
    assert "Review the observation" not in path.read_text()

    assert [item[0] for item in calls] == ["generate_hypotheses", "identify_evidence_gaps", "recommend"]
    assert all(schema and strict for _task, schema, strict, _limit, _system in calls)
    assert all(limit == 512 for _task, _schema, _strict, limit, _system in calls)
    assert all("Keep free-text values brief" in system
               for _task, _schema, _strict, _limit, system in calls)
    assert all("under 80 characters each" in system
               for _task, _schema, _strict, _limit, system in calls)
    assert result["trace_id"] == frame["trace_id"]
    assert result["frame_id"] == frame["frame_id"]
    assert result["mio_state"] == "complete"
    assert result["generation_method"] == "model"
    assert result["model"] == "fixture-model"
    assert result["prompt_tokens"] == 33 and result["completion_tokens"] == 15
    assert result["load_duration_ms"] == 21
    assert result["usage_status"] == "complete"
    assert [item["task"] for item in result["call_timings"]] == [item[0] for item in calls]
    assert all(item["elapsed_ns"] >= 0 and item["outcome"] == "success"
               for item in result["call_timings"])
    # The durable governance schema has a closed metadata allowlist and does
    # not persist task timings; they remain in the bounded lane result only.
    assert "call_timings" not in audit_records[0]["metadata"]
    assert result["summary"] == "Shared M.I.O. analysis completed; hypotheses remain unverified."
    assert len(result["hypotheses"]) == 2
    assert [item["statement"] for item in result["hypotheses"]] == [
        _safe_alt("credential_attack"), _safe_alt("misconfigured_automation")]
    assert "Possible credential attack" not in json.dumps(result["hypotheses"])
    assert all(item["verification"] == "model_proposed_unverified" for item in result["hypotheses"])
    assert all(item["source"] == "mio_validated_alternative" for item in result["hypotheses"])
    assert all(item["frame_refs"] == ["suricata_sid:42"] for item in result["hypotheses"])
    assert result["next_checks"] and all(type(item) is str for item in result["next_checks"])
    assert result["unknowns"][0] == "LIVE_ADAPTER_CONTEXT_LIMITED"
    assert len(result["unknowns"]) <= 12
    assert "action" not in result and "enforcement" not in result


def test_malformed_unknowns_are_omitted_from_both_operator_views(monkeypatch):
    import azazel_mio.assistant as mio_assistant
    from azazel_edge_ai import agent

    frame = {
        "schema_version": "mio.situation_frame.v2", "frame_id": "frame-current",
        "trace_id": "trace-current", "created_at": "2026-11-01T00:00:00Z",
        "mission": "Provide a read-only explanation of this accepted Edge event.",
        "current_defensive_state": "NOTIFY", "threat_level": "HIGH",
        "noc_summary": "No NOC evaluation supplied to this bounded live adapter.",
        "soc_summary": "Edge tactical scorer derived risk score: 72",
        "known_facts": ["Observed Suricata SID: 42"], "unknowns": ["LIVE_ADAPTER_CONTEXT_LIMITED"],
        "contradictions": [], "evidence_refs": ["suricata_sid:42"], "knowledge_refs": [],
        "knowledge_status": "not_provided", "deception_status": "not_provided",
        "provenance": {"known_facts": ["caller"], "evidence_refs": ["caller"]},
        "freshness_seconds": 0, "truncated": False, "actors": [], "actions": [],
        "deception_context": None,
    }
    class Assistance:
        def to_dict(self):
            return {"generation_method": "model", "state": "complete",
                    "unknowns": ["", "valid-looking but mixed with malformed item"],
                    "summary": "bounded test result", "hypotheses": [], "next_checks": []}
    class Core:
        def __init__(self, model):
            self.model = model
        def explain(self, *_args, **_kwargs):
            return Assistance()
    monkeypatch.setattr(mio_assistant, "AssistantCore", Core)

    result = agent._analyze_mio_fast_result(frame, 1.0)
    assert "unknowns" not in result and "unknowns_total" not in result
    assert result["uncertainties"] == []


def test_reviewed_qwen_overclaim_is_replaced_by_frame_only_fallback_and_refs_stay_scoped():
    import json
    from azazel_edge_ai.mio_model_lane import _bounded_hypotheses

    frame = {
        "frame_id": "mio-f9cf4069e17cb6d0-1:frame",
        "trace_id": "mio-f9cf4069e17cb6d0-1",
        "known_facts": ["Observed Suricata SID: 42", "Observed Suricata severity: 4"],
        "unknowns": ["MODEL_NOT_AVAILABLE", "LIVE_ADAPTER_CONTEXT_LIMITED"],
        # The scorer derived admin_port=22, but it is not a known fact carrying
        # a model evidence reference and cannot support a specific port claim.
        "soc_summary": "Edge tactical scorer derived risk score: 85; factors=severity=4,sid_present,threat_class=cred(44),admin_port=22",
        "evidence_refs": ["suricata_sid:42"],
    }
    exact_qwen = [
        {"statement": "The Edge event is consistent with a live adapter context limit exceeded scenario, where the observed SID 42 represents an active attack vector against a specific admin port (22) within a constrained network environment.",
         "hypothesis_alternative_id": "credential_attack", "frame_refs": ["suricata_sid:42"]},
        {"statement": "A benign or configuration explanation remains unverified from the supplied frame.",
         "hypothesis_alternative_id": "misconfigured_automation", "frame_refs": ["suricata_sid:42"]},
    ]
    paraphrased_bypass = [
        {**exact_qwen[0], "statement": "Credential theft is underway on port 42 in a restricted network."},
        exact_qwen[1],
    ]
    projected = _bounded_hypotheses(exact_qwen, frame)
    paraphrased = _bounded_hypotheses(paraphrased_bypass, frame)
    assert projected == paraphrased
    assert len(projected) == 2
    first, second = projected
    assert first["source"] == "mio_validated_alternative"
    assert first["verification"] == "model_proposed_unverified"
    assert first["hypothesis_alternative_id"] == "credential_attack"
    assert first["statement"] == _safe_alt("credential_attack")
    assert second["hypothesis_alternative_id"] == "misconfigured_automation"
    assert second["statement"] == _safe_alt("misconfigured_automation")
    assert all(item["frame_refs"] == ["suricata_sid:42"] for item in projected)
    assert all("supporting_evidence_refs" not in item for item in projected)

    unknown_slot = [{"statement": exact_qwen[0]["statement"],
                     "hypothesis_alternative_id": "unreviewed_context_exceeded_attack",
                     "frame_refs": ["suricata_sid:42"]}]
    assert _bounded_hypotheses(unknown_slot, frame) == []
    generic_slots = _bounded_hypotheses([
        {"statement": "credential theft is underway", "hypothesis_alternative_id": "hostile_activity",
         "frame_refs": ["suricata_sid:42"]},
        {"statement": "restricted network", "hypothesis_alternative_id": "benign_activity",
         "frame_refs": ["suricata_sid:42"]},
        {"statement": "port 22", "hypothesis_alternative_id": "insufficient_evidence",
         "frame_refs": ["suricata_sid:42"]},
    ], frame)
    assert [item["hypothesis_alternative_id"] for item in generic_slots] == [
        "hostile_activity", "benign_activity", "insufficient_evidence"]
    assert [item["statement"] for item in generic_slots] == [
        _safe_alt("hostile_activity"), _safe_alt("benign_activity"), _safe_alt("insufficient_evidence")]
    assert all("42" not in item["statement"] for item in projected)
    assert "context" not in json.dumps(projected).lower()


def test_truncated_outer_usage_is_counted_once_and_core_error_fallback_is_partial(monkeypatch):
    import json
    from azazel_edge_ai import agent

    frame = {
        "schema_version": "mio.situation_frame.v2", "frame_id": "frame-telemetry",
        "trace_id": "trace-telemetry", "created_at": "2026-11-01T00:00:00Z",
        "mission": "Provide a read-only explanation of this accepted Edge event.",
        "current_defensive_state": "OBSERVE", "threat_level": "HIGH",
        "noc_summary": "No NOC evaluation supplied to this bounded live adapter.",
        "soc_summary": "Observed authentication login failures",
        "known_facts": ["Observed Suricata SID: 42"], "unknowns": ["LIVE_ADAPTER_CONTEXT_LIMITED"],
        "contradictions": [], "evidence_refs": ["suricata_sid:42"], "knowledge_refs": [],
        "knowledge_status": "not_provided", "deception_status": "not_provided",
        "provenance": {"known_facts": ["caller"], "evidence_refs": ["caller"]},
        "freshness_seconds": 0, "truncated": False, "actors": [], "actions": [],
        "deception_context": None,
    }
    def hypothesis(hid, alternative, statement):
        return {"hypothesis_id": hid, "hypothesis_alternative_id": alternative,
                "statement": statement, "status": "proposed",
                "supporting_evidence_refs": ["suricata_sid:42"],
                "contradicting_evidence_refs": [], "assumptions": [],
                "falsification_conditions": ["new evidence contradicts this"],
                "expected_observations": [], "missing_evidence": []}
    parsed = {
        "generate_hypotheses": {"hypotheses": [
            hypothesis("h1", "credential_attack", "possible credential theft"),
            hypothesis("h2", "misconfigured_automation", "insufficient evidence") ]},
        "identify_evidence_gaps": {"evidence_gaps": []},
    }
    usage = [(1547, 212, 11_520_791, "stop"),
             (1421, 8, 1_409_958, "stop"),
             (1467, 384, 1_592_167, "length")]
    requests = []
    def fake_post(_target, path, body, _timeout, deadline_monotonic=None, cancel_check=None):
        assert path == "/api/chat"
        request = json.loads(body)
        prompt = request["messages"][1]["content"]
        control = prompt.split("TRUSTED_CONTROL\n", 1)[1].split("\nEND_TRUSTED_CONTROL", 1)[0]
        task = json.loads(control)["task"]
        index = len(requests)
        requests.append(task)
        prompt_count, completion_count, load_ns, done_reason = usage[index]
        # The third completion is invalid inner JSON after a valid outer Ollama
        # response. Outer usage must be metered before strict decoding fails.
        content = json.dumps(parsed[task]) if index < 2 else "{truncated_completion"
        outer = {"model": "qwen3.5:0.8b", "message": {"content": content},
                 "prompt_eval_count": prompt_count, "eval_count": completion_count,
                 "load_duration": load_ns, "done_reason": done_reason}
        return json.dumps(outer).encode()

    class Governance:
        def __init__(self):
            self.records = []
        def record_structured_result(self, **kwargs):
            self.records.append(kwargs)
            return True
    governance = Governance()
    monkeypatch.setattr(agent, "_post_to_llm_endpoint", fake_post)
    monkeypatch.setattr(agent, "_mio_model_endpoint_target",
                        lambda: ("http", "127.0.0.1", ("127.0.0.1",), 11434, ""))
    monkeypatch.setattr(agent, "_select_analyst_model", lambda: "qwen3.5:0.8b")
    monkeypatch.setattr(agent, "AI_GOVERNANCE", governance)

    lane = LiveMioModelLane(enabled=True, analyze=agent._governed_mio_model_analyze,
        fast_snapshot=lambda: _fast("1", "external-trace", mio_trace_id="trace-telemetry", frame_id="frame-telemetry"),
        frame_snapshot=lambda _generation: frame)
    lane.submit("1", "external-trace")
    result = _wait(lane, "partial")

    assert requests == ["generate_hypotheses", "identify_evidence_gaps", "recommend"]
    assert result["status"] == "partial" and result["is_current"] is True
    assert result["mio_state"] == "error_fallback" and result["outcome"] == "partial"
    assert result["request_count"] == 3
    assert result["metered_request_count"] == 3 and result["unknown_usage_request_count"] == 0
    assert result["prompt_tokens"] == 4435 and result["completion_tokens"] == 604
    assert result["load_duration_ms"] == 13
    assert result["truncated_count"] == 1 and result["usage_status"] == "partial"
    assert len(result["hypotheses"]) == 2
    assert governance.records[-1]["candidate_scope"] == "mio_read_only_advisory"
    assert governance.records[-1]["decision"] == "degraded"
    metadata = governance.records[-1]["metadata"]
    assert metadata["request_count"] == 3 and metadata["truncated_count"] == 1
    assert "truncated_completion" not in json.dumps(result)
    diagnostics = json.dumps(lane.diagnostics()).lower()
    assert "trusted_control" not in diagnostics and "truncated_completion" not in diagnostics


def _complete_model_result(truncated_count):
    result = {
        "summary": "measured", "outcome": "completed", "mio_state": "complete",
        "generation_method": "model", "frame_id": "frame-abc", "trace_id": "trace-abc",
    }
    if truncated_count is not _MISSING:
        result["truncated_count"] = truncated_count
    return result


_MISSING = object()


def _lane_with_truncated_count(truncated_count):
    return LiveMioModelLane(enabled=True,
        analyze=lambda payload, remaining: _complete_model_result(truncated_count),
        fast_snapshot=_fast, frame_snapshot=lambda generation: {
            "frame_id": "frame-abc", "trace_id": "trace-abc", "evidence_refs": []})


def test_truncated_count_accepts_exact_ints_zero_through_four():
    for value in range(5):
        lane = _lane_with_truncated_count(value)
        lane.submit("7", "trace-abc")
        result = _wait(lane, "complete" if value == 0 else "partial")
        assert result["truncated_count"] == value, value
        assert result["status"] == ("complete" if value == 0 else "partial"), value


def test_lying_analyzer_usage_status_cannot_make_incomplete_metering_complete():
    # Valid truncation 0 but only one of two requests metered: usage must stay partial.
    lane = LiveMioModelLane(enabled=True,
        analyze=lambda payload, remaining: {
            **_complete_model_result(0), "request_count": 2, "metered_request_count": 1,
            "unknown_usage_request_count": 0, "usage_status": "complete"},
        fast_snapshot=_fast, frame_snapshot=lambda generation: {
            "frame_id": "frame-abc", "trace_id": "trace-abc", "evidence_refs": []})
    lane.submit("7", "trace-abc")
    result = _wait(lane, "complete")
    assert result["truncated_count"] == 0
    assert result["usage_status"] == "partial"
    assert result["unknown_usage_request_count"] == 1


def test_lying_analyzer_partial_status_cannot_hide_complete_counts():
    lane = LiveMioModelLane(enabled=True,
        analyze=lambda payload, remaining: {
            **_complete_model_result(0), "request_count": 1, "metered_request_count": 1,
            "unknown_usage_request_count": 0, "usage_status": "partial"},
        fast_snapshot=_fast, frame_snapshot=lambda generation: {
            "frame_id": "frame-abc", "trace_id": "trace-abc", "evidence_refs": []})
    lane.submit("7", "trace-abc")
    result = _wait(lane, "complete")
    assert result["truncated_count"] == 0
    assert result["usage_status"] == "complete"
    assert result["unknown_usage_request_count"] == 0


def test_shared_truncated_count_helper_bounds_present_values():
    for value in (0, 1, 2, 3, 4):
        assert bounded_truncated_count(value) == value
    for value in (True, False, 0.0, 1.0, "0", None, [0], {}, -1, 5, 2**70, float("nan")):
        assert bounded_truncated_count(value) == 4, value


def test_bounded_usage_truncated_count_parity_with_lane():
    # Present malformed values fail closed to 4 exactly as the lane does; a missing key is 0.
    for value in (0, 1, 4, True, "1", 5, -1, None):
        usage = bounded_usage({"request_count": 1, "metered_request_count": 1, "truncated_count": value})
        assert usage["truncated_count"] == bounded_truncated_count(value), value
        assert usage["usage_status"] != "complete" or value == 0, value
    assert bounded_usage({"request_count": 1, "metered_request_count": 1})["truncated_count"] == 0


def test_lane_truncated_count_matches_bounded_usage_for_present_values():
    for value in (0, 1, 4, True, "1", 5, -1, None):
        lane = _lane_with_truncated_count(value)
        lane.submit("7", "trace-abc")
        result = _wait(lane, "complete" if value == 0 else "partial")
        assert result["truncated_count"] == bounded_truncated_count(value), value


def test_malformed_truncated_count_never_yields_complete_result():
    malformed = [True, False, 0.0, 1.0, "0", "1", None, _MISSING, [0], {}, -1, 5, 2**70, float("nan")]
    for value in malformed:
        lane = _lane_with_truncated_count(value)
        lane.submit("7", "trace-abc")
        result = _wait(lane, "partial")
        assert result["status"] == "partial", value
        assert result["truncated_count"] == 4, value
        assert result["usage_status"] != "complete", value
        assert result["status"] != "complete", value


def _safe_alt(alternative_id):
    from azazel_edge_ai.mio_model_lane import _ALTERNATIVE_ROLES, _ROLE_TEXT
    return _ROLE_TEXT[_ALTERNATIVE_ROLES[alternative_id]]


def test_missing_governance_actual_submit_and_snapshot_never_invokes_analyzer(monkeypatch):
    from azazel_edge_ai import agent

    calls = []
    lane = LiveMioModelLane(enabled=True,
        analyze=lambda payload, remaining: calls.append(payload) or {"summary": "must not surface"},
        fast_snapshot=lambda: _fast(), authorize=agent._authorize_mio_model_event)
    monkeypatch.setattr(agent, "LIVE_MIO_MODEL_LANE", lane)
    monkeypatch.setattr(agent, "AI_GOVERNANCE", None)
    monkeypatch.setattr(agent, "MIO_MODEL_ENABLED", True)
    agent._submit_governed_mio_model(_advisory_for_model_test(), {"generation": "7"})
    result = _wait(lane, "skipped")
    assert result["reason"] == "governance_denied:audit_unavailable"
    assert result["summary"] == ""
    assert calls == []


def _advisory_for_model_test():
    return {"trace_id": "trace-model-test", "risk_score": 55, "risk_level": "MEDIUM",
            "signature": "synthetic alert", "category": "synthetic", "summary": "synthetic summary"}


def _real_adapter_with_blocking_fake_core():
    import threading
    import time
    from types import SimpleNamespace
    from azazel_edge_ai.mio_live_auxiliary import LiveMioAuxiliary

    adapter = LiveMioAuxiliary(max_age_seconds=4)
    limit = time.monotonic() + 2
    while time.monotonic() < limit and adapter._frame_type is None:
        time.sleep(0.005)
    entered_first = threading.Event()
    entered_second = threading.Event()
    release = threading.Event()
    calls = []

    class Frame:
        def __init__(self, payload):
            self._payload = payload
            self.frame_id = payload["frame_id"]
            self.trace_id = payload["trace_id"]
        @classmethod
        def from_dict(cls, payload):
            return cls(payload)
        def to_dict(self):
            return dict(self._payload)

    class Core:
        def explain(self, frame, **kwargs):
            calls.append(frame.trace_id)
            (entered_first if len(calls) == 1 else entered_second).set()
            release.wait(2)
            return SimpleNamespace(to_dict=lambda: {
                "schema_version": "mio.assistance.v1", "frame_id": frame.frame_id,
                "trace_id": frame.trace_id, "dependency_outcome": {"knowledge": "not_provided"},
            })

    adapter._frame_type = Frame
    adapter._core = Core()
    adapter._knowledge_statuses = frozenset({"not_provided"})
    return adapter, entered_first, entered_second, release, calls


def _accepted_event(trace):
    return {"normalized": {"event_type": "alert", "sid": 42},
            "defense": {"action": "notify"}, "enforcement": {
                "trace_id": trace, "mode": "dry_run", "result": "planned_not_applied"}}


def test_real_auxiliary_pending_generation_waits_for_matching_fast_completion():
    import time
    adapter, entered, _entered_second, release, _core_calls = _real_adapter_with_blocking_fake_core()
    analyzed = []
    request = adapter.submit(_accepted_event("rust-trace-current"), score=72,
                             factors=["fixture"], risk_level="HIGH")
    queued = adapter.snapshot()
    assert request["generation"] == queued["generation"] == "1"
    assert queued["status"] == "queued" and queued["trace_id"] == "rust-trace-current"
    assert queued["is_current"] is False

    def analyze(frame, remaining):
        analyzed.append((frame["frame_id"], frame["trace_id"]))
        return {"summary": "accepted fake result", "model": "fixture",
                "frame_id": frame["frame_id"], "trace_id": frame["trace_id"],
                "mio_state": "complete", "generation_method": "model", "outcome": "completed",
                "truncated_count": 0}

    lane = LiveMioModelLane(enabled=True, analyze=analyze,
        fast_snapshot=adapter.snapshot, frame_snapshot=adapter.frame_snapshot, max_age_seconds=3)
    lane.submit(request["generation"], request["trace_id"])
    assert entered.wait(1)
    assert lane.snapshot()["status"] == "queued"
    assert analyzed == []
    release.set()
    result = _wait(lane, "complete", timeout=2)
    assert result["frame_generation"] == "1"
    assert result["frame_id"] == analyzed[0][0]
    assert result["trace_id"] == analyzed[0][1]
    assert len(analyzed) == 1


def test_real_auxiliary_new_queued_generation_clears_previous_freshness():
    import time
    adapter, entered_first, entered_second, release, _core_calls = _real_adapter_with_blocking_fake_core()
    first = adapter.submit(_accepted_event("trace-first"), score=60, factors=[], risk_level="MEDIUM")
    assert entered_first.wait(1)
    release.set()
    deadline = time.monotonic() + 1
    while time.monotonic() < deadline and adapter.snapshot()["status"] != "complete":
        time.sleep(0.005)
    assert adapter.snapshot().get("completed_at")

    release.clear()
    second = adapter.submit(_accepted_event("trace-second"), score=61, factors=[], risk_level="MEDIUM")
    assert second["generation"] == "2"
    queued = adapter.snapshot()
    assert queued["status"] == "queued" and queued["is_current"] is False
    assert "completed_at" not in queued and "age_seconds" not in queued
    assert entered_second.wait(1)
    release.set()


def test_real_auxiliary_new_event_supersedes_old_slow_generation():
    import time
    adapter, entered_first, entered_second, release, core_calls = _real_adapter_with_blocking_fake_core()
    analyzed = []
    lane = LiveMioModelLane(enabled=True,
        analyze=lambda frame, remaining: analyzed.append((frame["frame_id"], frame["trace_id"])) or {
            "summary": "new current result", "model": "fixture",
            "frame_id": frame["frame_id"], "trace_id": frame["trace_id"],
            "mio_state": "complete", "generation_method": "model", "outcome": "completed",
            "truncated_count": 0},
        fast_snapshot=adapter.snapshot, frame_snapshot=adapter.frame_snapshot, max_age_seconds=3)
    old = adapter.submit(_accepted_event("rust-trace-old"), score=72, factors=[], risk_level="HIGH")
    lane.submit(old["generation"], old["trace_id"])
    assert entered_first.wait(1)

    new = adapter.submit(_accepted_event("rust-trace-new"), score=73, factors=[], risk_level="HIGH")
    assert new["generation"] == "2"
    assert adapter.snapshot()["generation"] == "2"
    assert adapter.snapshot()["status"] == "queued"
    assert adapter.frame_snapshot("1") is None
    lane.submit(new["generation"], new["trace_id"])
    release.set()
    assert entered_second.wait(1)
    result = _wait(lane, "complete", timeout=2)
    assert result["frame_generation"] == "2"
    assert result["trace_id"] == analyzed[0][1]
    assert len(analyzed) == 1
    assert analyzed[0][1] != core_calls[0]
    assert adapter.snapshot()["status"] == "complete"
    assert adapter.snapshot()["generation"] == "2"


def test_supersede_cancels_inflight_loopback_model_request_and_next_generation_runs():
    import http.server
    import threading
    from azazel_edge_ai import agent

    first_request_entered = threading.Event()
    release_first_handler = threading.Event()
    request_lock = threading.Lock()
    request_count = 0

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            nonlocal request_count
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            with request_lock:
                request_count += 1
                number = request_count
            if number == 1:
                first_request_entered.set()
                release_first_handler.wait(3)
            body = b"{}"
            try:
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                # The first client is expected to close its socket on supersede.
                pass

        def log_message(self, *_args):
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    serve_thread = threading.Thread(target=server.serve_forever, daemon=True)
    serve_thread.start()
    target = ("http", "127.0.0.1", ("127.0.0.1",), server.server_address[1], "")
    fast = {"value": _fast("7", "trace-old", frame_id="frame-old")}
    old_call_cancelled = threading.Event()
    audited = []

    def analyze(payload, remaining, stale_check):
        try:
            agent._post_to_llm_endpoint(
                target, "/api/chat", b"{}", timeout_sec=remaining,
                cancel_check=stale_check,
            )
        except TimeoutError:
            if payload["frame_id"] == "frame-old" and stale_check():
                old_call_cancelled.set()
                return {
                    "model": "fixture", "request_count": 1, "metered_request_count": 0,
                    "unknown_usage_request_count": 1, "prompt_tokens": 0,
                    "completion_tokens": 0, "truncated_count": 0,
                    "call_timings": [{"task": "recommend", "elapsed_ns": 10_000,
                                      "outcome": "failure"}],
                    "outcome": "superseded", "mio_state": "error_fallback",
                    "generation_method": "static_reference", "frame_id": payload["frame_id"],
                    "trace_id": payload["trace_id"],
                }
            raise
        return {
            "summary": "current advisory", "model": "fixture",
            "frame_id": payload["frame_id"], "trace_id": payload["trace_id"],
            "mio_state": "complete", "generation_method": "model",
            "outcome": "completed", "truncated_count": 0,
            "request_count": 1, "metered_request_count": 1,
        }

    lane = LiveMioModelLane(
        enabled=True, analyze=analyze, fast_snapshot=lambda: fast["value"],
        frame_snapshot=lambda generation: {
            "frame_id": "frame-old" if generation == "7" else "frame-new",
            "trace_id": "trace-old" if generation == "7" else "trace-new",
            "evidence_refs": [],
        },
        max_age_seconds=2,
        audit_result=lambda _trace_id, result: audited.append(dict(result)),
    )
    try:
        lane.submit("7", "trace-old")
        assert first_request_entered.wait(1)
        fast["value"] = _fast("8", "trace-new", frame_id="frame-new")
        lane.submit("8", "trace-new")

        assert old_call_cancelled.wait(0.5)
        result = _wait(lane, "complete", timeout=1)
        assert result["generation"] == "2"
        assert result["frame_generation"] == "8"
        assert request_count == 2
        superseded = next(item for item in audited if item.get("reason") == "superseded")
        assert superseded["request_count"] == 1
        assert superseded["unknown_usage_request_count"] == 1
        assert superseded["call_timings"][0]["outcome"] == "failure"
    finally:
        release_first_handler.set()
        server.shutdown()
        server.server_close()
        serve_thread.join(timeout=1)


def test_lane_skips_both_legacy_llm_and_ops_coach_queued_requests():
    from azazel_edge_ai import agent

    assert agent._legacy_ollama_skip_reason({"llm": {"status": "queued"}}) == "legacy_llm_already_routed"
    assert agent._legacy_ollama_skip_reason({
        "llm": {"status": "skipped_non_ambiguous"},
        "ops_coach": {"status": "queued"},
    }) == "legacy_ops_coach_already_routed"
    assert agent._legacy_ollama_skip_reason({"llm": {"status": "skipped_non_ambiguous"}}) == ""


def test_accrued_failure_metrics_survive_governance_and_worker(monkeypatch):
    import json
    from azazel_edge_ai import agent
    from azazel_edge_ai.mio_model_lane import MioModelFailure

    for reason in ("model_error", "deadline_exceeded"):
        audits = []
        def fail(*args):
            raise MioModelFailure(reason, {"model": "fixture", "request_count": 2,
                "metered_request_count": 1, "prompt_tokens": 37, "completion_tokens": 11,
                "call_timings": [{"task": "recommend", "elapsed_ns": 1234,
                                  "outcome": "failure", "prompt": "private prompt"}],
                "summary": "private completion", "prompt": "private prompt"})
        monkeypatch.setattr(agent, "_analyze_mio_fast_result", fail)
        monkeypatch.setattr(agent, "_audit_mio_model_result", lambda trace, result: audits.append(result))
        lane = LiveMioModelLane(enabled=True, analyze=agent._governed_mio_model_analyze,
            fast_snapshot=_fast, frame_snapshot=lambda _: {"frame_id": "frame-abc", "trace_id": "trace-abc"})
        lane.submit("7", "trace-abc")
        result = _wait(lane, "degraded")
        assert result["reason"] == reason
        for measured in (result, audits[0], lane.diagnostics()[0]):
            assert measured["request_count"] == 2
            assert measured["metered_request_count"] == 1
            assert measured["prompt_tokens"] == 37
            assert measured["completion_tokens"] == 11
            assert measured["model"] == "fixture"
            assert measured["call_timings"] == [{"task": "recommend", "elapsed_ns": 1234,
                                                   "outcome": "failure"}]
            assert "private" not in json.dumps(measured)
        assert result["unknown_usage_request_count"] == 1
        assert result["summary"] == ""


def test_validated_alternatives_without_refs_keep_only_fixed_unverified_context():
    import json
    from azazel_edge_ai.mio_model_lane import _bounded_hypotheses
    result = _bounded_hypotheses([
        {"hypothesis_alternative_id": "credential_attack", "statement": "private model claim"},
        {"hypothesis_alternative_id": "misconfigured_automation", "frame_refs": []},
        {"hypothesis_alternative_id": "invented", "statement": "private model claim"},
    ], {"evidence_refs": ["sid:42"]})
    assert len(result) == 2
    assert all(item["frame_refs"] == [] and item["context_only"] for item in result)
    assert all(item["verification"] == "model_proposed_unverified" for item in result)
    assert all("does not establish it" in item["statement"] for item in result)
    assert "private" not in json.dumps(result)


def test_analyzer_preserves_outer_usage_when_core_or_deadline_fails(monkeypatch):
    import pytest
    from azazel_edge_ai import agent
    from azazel_edge_ai.mio_model_lane import MioModelFailure
    from azazel_mio.assistant import AssistantCore
    monkeypatch.setattr(agent, "_mio_model_endpoint_target", lambda: None)
    frame = {
        "schema_version": "mio.situation_frame.v2", "frame_id": "frame-current",
        "trace_id": "trace-current", "created_at": "2026-11-01T00:00:00Z",
        "mission": "Provide a read-only explanation of this accepted Edge event.",
        "current_defensive_state": "NOTIFY", "threat_level": "HIGH",
        "noc_summary": "No NOC evaluation supplied to this bounded live adapter.",
        "soc_summary": "Edge tactical scorer derived risk score: 72",
        "known_facts": ["Observed Suricata SID: 42"], "unknowns": ["LIVE_ADAPTER_CONTEXT_LIMITED"],
        "contradictions": [], "evidence_refs": ["suricata_sid:42"], "knowledge_refs": [],
        "knowledge_status": "not_provided", "deception_status": "not_provided",
        "provenance": {"known_facts": ["caller"], "evidence_refs": ["caller"]},
        "freshness_seconds": 0, "truncated": False, "actors": [], "actions": [],
        "deception_context": None,
    }

    for failure in (RuntimeError("private completion"), TimeoutError("private prompt")):
        def explain(self, frame, **kwargs):
            assert kwargs.get("knowledge_attempted") is False
            # Exercise the real transport metadata callback before core failure.
            self.model("generate_hypotheses", "private request")
            raise failure
        def chat(*args, **kwargs):
            kwargs["metadata_callback"]({"model": "fixture", "prompt_tokens": 17,
                "completion_tokens": 9, "load_duration_ms": 3})
            return {"parsed": {}, "model": "fixture"}
        monkeypatch.setattr(AssistantCore, "explain", explain)
        monkeypatch.setattr(agent, "_ollama_chat", chat)
        import azazel_mio.playbook as playbook
        monkeypatch.setattr(playbook, "compiled_model_response_schema", lambda *args: {})
        with pytest.raises(MioModelFailure) as caught:
            agent._analyze_mio_fast_result(frame, 1.0)
        assert caught.value.metrics["request_count"] == 1
        assert caught.value.metrics["prompt_tokens"] == 17
        assert caught.value.metrics["completion_tokens"] == 9
        assert caught.value.metrics["model"] == "fixture"
        assert len(caught.value.metrics["call_timings"]) == 1
        timing = caught.value.metrics["call_timings"][0]
        assert timing["task"] == "generate_hypotheses"
        assert timing["elapsed_ns"] >= 0 and timing["outcome"] == "success"
        assert caught.value.reason == ("deadline_exceeded" if isinstance(failure, TimeoutError) else "model_error")


def test_measured_mio_transport_retains_failure_timing_without_payload(monkeypatch):
    import json
    import pytest
    from azazel_edge_ai import agent
    from azazel_edge_ai.mio_model_lane import MioModelFailure
    from azazel_mio.assistant import AssistantCore

    frame = {
        "schema_version": "mio.situation_frame.v2", "frame_id": "frame-current",
        "trace_id": "trace-current", "created_at": "2026-11-01T00:00:00Z",
        "mission": "Provide a read-only explanation of this accepted Edge event.",
        "current_defensive_state": "NOTIFY", "threat_level": "HIGH",
        "noc_summary": "No NOC evaluation supplied to this bounded live adapter.",
        "soc_summary": "Edge tactical scorer derived risk score: 72",
        "known_facts": ["Observed Suricata SID: 42"], "unknowns": ["LIVE_ADAPTER_CONTEXT_LIMITED"],
        "contradictions": [], "evidence_refs": ["suricata_sid:42"], "knowledge_refs": [],
        "knowledge_status": "not_provided", "deception_status": "not_provided",
        "provenance": {"known_facts": ["caller"], "evidence_refs": ["caller"]},
        "freshness_seconds": 0, "truncated": False, "actors": [], "actions": [],
        "deception_context": None,
    }

    def fail_explain(self, _frame, **_kwargs):
        self.model("recommend", "private prompt")

    def fail_chat(*_args, **_kwargs):
        raise RuntimeError("private model response")

    monkeypatch.setattr(AssistantCore, "explain", fail_explain)
    monkeypatch.setattr(agent, "_ollama_chat", fail_chat)
    import azazel_mio.playbook as playbook
    monkeypatch.setattr(playbook, "compiled_model_response_schema", lambda *_args: {})

    with pytest.raises(MioModelFailure) as caught:
        agent._analyze_mio_fast_result(frame, 1.0)

    timings = caught.value.metrics["call_timings"]
    assert len(timings) == 1
    assert timings[0]["task"] == "recommend"
    assert timings[0]["elapsed_ns"] >= 0
    assert timings[0]["outcome"] == "failure"
    assert "private" not in json.dumps(timings)


def test_bounded_call_timings_clamps_and_drops_untrusted_fields():
    from azazel_edge_ai.mio_model_lane import bounded_call_timings, bounded_usage

    values = [
        {"task": "recommend", "elapsed_ns": 99_000_000_000, "outcome": "success",
         "prompt": "private prompt", "response": "private completion"},
        {"task": "private_task", "elapsed_ns": 1, "outcome": "success"},
        {"task": "generate_hypotheses", "elapsed_ns": True, "outcome": "success"},
        {"task": "identify_evidence_gaps", "elapsed_ns": 10, "outcome": "private error"},
    ]
    expected = [{"task": "recommend", "elapsed_ns": 10_000_000_000,
                 "outcome": "success"}]
    assert bounded_call_timings(values) == expected
    assert bounded_usage({"request_count": 1, "metered_request_count": 1,
                          "usage_status": "unknown", "call_timings": values})["call_timings"] == expected


def test_validation_diagnostic_closed_vocabulary_and_strict_shape():
    from azazel_edge_ai.mio_model_lane import bounded_validation_diagnostic

    stages = ("unknown", "playbook", "generate_hypotheses", "identify_evidence_gaps",
              "update_hypotheses", "recommend")
    classes = ("unknown", "output_shape", "alternative_slots", "model_identifier",
               "evidence_grounding", "raw_payload", "hypothesis_structure", "evidence_gap",
               "hypothesis_lifecycle", "recommendation_structure", "unsupported_claim")
    for stage in stages:
        for rejection_class in classes:
            value = {"stage": stage, "rejection_class": rejection_class}
            assert bounded_validation_diagnostic(value) == value
    valid = {"stage": "recommend", "rejection_class": "unsupported_claim"}
    for malformed in (None, [], "private user text", {}, {"stage": "recommend"},
                      {**valid, "errors": "private model/error text"},
                      {**valid, "stage": "recommend:private"},
                      {**valid, "rejection_class": "unsupported_claim:private"},
                      {**valid, "stage": True}, {**valid, "stage": ["recommend"]},
                      {**valid, "rejection_class": 1}, {**valid, "rejection_class": {}},
                      {**valid, "stage": "x" * 100_000}):
        assert bounded_validation_diagnostic(malformed) == {}


def test_validation_diagnostic_lane_propagates_only_closed_fields():
    valid = {"stage": "generate_hypotheses", "rejection_class": "alternative_slots"}
    for diagnostic in (valid, {**valid, "raw": "private model/user/error text"}):
        lane = LiveMioModelLane(enabled=True, analyze=lambda payload, remaining: {
            "outcome": "degraded", "mio_state": "validation_rejected",
            "generation_method": "deterministic", "validation_rejection": "validation_rejected",
            "validation_diagnostic": diagnostic, "errors": ["private model/user/error text"],
            "frame_id": "frame-abc", "trace_id": "trace-abc",
        }, fast_snapshot=_fast, frame_snapshot=lambda generation: {
            "frame_id": "frame-abc", "trace_id": "trace-abc", "evidence_refs": []})
        lane.submit("7", "trace-abc")
        result = _wait(lane, "degraded")
        assert result["reason"] == "mio_no_model_contribution"
        assert result["validation_rejection"] == "validation_rejected"
        assert result["authority"] == "read_only_advisory"
        assert result.get("validation_diagnostic") == (valid if diagnostic == valid else None)
        assert "private model/user/error text" not in str(result) + str(lane.diagnostics())


def test_lane_recomputes_usage_status_ignoring_analyzer_complete_with_malformed_truncation():
    for bad in (-1, 5, True, "0", None):
        lane = LiveMioModelLane(enabled=True,
            analyze=lambda payload, remaining, bad=bad: {
                **_complete_model_result(bad), "request_count": 1, "metered_request_count": 1,
                "unknown_usage_request_count": 3, "usage_status": "complete"},
            fast_snapshot=_fast, frame_snapshot=lambda generation: {
                "frame_id": "frame-abc", "trace_id": "trace-abc", "evidence_refs": []})
        lane.submit("7", "trace-abc")
        result = _wait(lane, "partial")
        assert result["truncated_count"] == 4 and result["usage_status"] == "partial", bad
        assert result["unknown_usage_request_count"] == 0, bad
