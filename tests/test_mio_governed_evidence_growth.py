"""Exercise the pinned AssistantCore through the governed worker's model callback."""
import json

import pytest

from azazel_edge.mio import governed_trace
from azazel_edge.mio.trace_export import export_incident
from azazel_edge_ai import agent
from azazel_mio.contracts import MioSituationFrame


@pytest.mark.parametrize("change", ["add", "withdraw", "cite_new"])
def test_inflight_evidence_scope_in_product_model_analysis(change, tmp_path, monkeypatch):
    original = "suricata_sid:42"
    added = "suricata_sid:43"
    frame = MioSituationFrame.build(frame_id="frame-1", trace_id="trace-1",
        created_at="2026-11-01T00:00:00Z", mission="Explain authentication observations",
        current_defensive_state="NOTIFY", threat_level="HIGH",
        soc_summary="Observed authentication login failures",
        known_facts=("Observed Suricata SID: 42",), evidence_refs=(original,)).to_dict()
    output = tmp_path / "audit.jsonl"
    config = tmp_path / "audit.json"
    config.write_text(json.dumps({"schema": "mio.trace_audit_config.v1",
                                  "enabled": True, "path": str(output)}))
    load_worker = governed_trace._worker
    monkeypatch.setattr(governed_trace, "_worker", lambda _: load_worker(str(config)))
    nested = []
    inserted = False
    citation = added if change == "cite_new" else original

    def chat(_payload, **kwargs):
        nonlocal inserted
        control = kwargs["user_content"].split("TRUSTED_CONTROL\n", 1)[1].split("\nEND_TRUSTED_CONTROL", 1)[0]
        task = json.loads(control)["task"]
        if not inserted:
            inserted = True
            grown = dict(frame, frame_id="frame-2", evidence_refs=[original, added])
            nested.append(agent._analyze_mio_fast_result(grown, 2))
            if change == "withdraw":
                nested.append(agent._analyze_mio_fast_result(dict(frame, frame_id="frame-3"), 2))
        if task == "generate_hypotheses":
            response = {"hypotheses": [
                {"hypothesis_id": ident, "hypothesis_alternative_id": alternative,
                 "statement": statement, "status": "proposed", "supporting_evidence_refs": [citation],
                 "contradicting_evidence_refs": [], "assumptions": [],
                 "falsification_conditions": ["New evidence contradicts this"],
                 "expected_observations": [], "missing_evidence": []}
                for ident, alternative, statement in (
                    ("h1", "credential_attack", "Possible credential attack"),
                    ("h2", "misconfigured_automation", "Possible benign automation"))]}
        elif task == "identify_evidence_gaps":
            response = {"evidence_gaps": []}
        else:
            assert task == "recommend"
            response = {"summary": "Review the observation", "recommended_action": "OBSERVE",
                        "rationale": "One alert is limited evidence.", "evidence_refs": [citation],
                        "limitations": ["Intent unknown."]}
        return {"parsed": response, "model": "fixture"}

    monkeypatch.setattr(agent, "_ollama_chat", chat)
    result = agent._analyze_mio_fast_result(frame, 2)
    # The coalesced call consumed no model budget and published no model work.
    assert nested[0]["request_count"] == 0 and nested[0]["hypotheses"] == []
    records = export_incident(str(output), trace_id="trace-1")["records"]
    if change == "add":
        assert result["outcome"] == "completed"
        assert [h["frame_refs"] for h in result["hypotheses"]] == [[original], [original]]
        assert len(records) == 1 and records[0]["frame_id"] == "frame-1"
    elif change == "withdraw":
        assert nested[1]["outcome"] == "completed"
        assert result["mio_state"] == "stale_superseded" and not result["hypotheses"]
        assert [r["frame_id"] for r in records] == ["frame-3", "frame-1"]
    else:
        assert result["mio_state"] == "validation_rejected" and not result["hypotheses"]
        assert len(records) == 1 and records[0]["terminal_state"] == "validation_rejected"
