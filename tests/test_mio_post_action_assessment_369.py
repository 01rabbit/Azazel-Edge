from dataclasses import replace

import pytest

from azazel_edge.outcome.adapter import from_rust_event
from azazel_edge.outcome.mio_assessment import FollowupExpectation, build_outcome_assessment, validate_outcome_assessment
from azazel_edge.outcome.telemetry import OutcomeTelemetryCollector
from test_outcome_telemetry_g3 import FakeSource, activity_event, policy, rust_event


@pytest.fixture
def window():
    collector = OutcomeTelemetryCollector(source=FakeSource(), policy=policy(post_seconds=3),
        interface="br0", sample_interval_seconds=1, buffer_seconds=60, max_pending=2)
    event = rust_event(ts="1970-01-01T00:16:40Z", trace="decision-a")
    event["enforcement"]["metadata"]["apply_confirmed_epoch"] = 999.5
    bundle = from_rust_event(event)
    expectation = FollowupExpectation("h1", bundle.correlation.reasoning_trace_id,
                                      bundle.execution.decision_id, 900, 998.0)
    for epoch in (997, 998, 999):
        collector.record_sample(epoch=epoch)
    collector.observe_event(event, observed_epoch=1000)
    followup = activity_event(ts="1970-01-01T00:16:41Z", trace="followup-a")
    collector.observe_event(followup, observed_epoch=1001)
    for epoch in (1001, 1002, 1003):
        collector.record_sample(epoch=epoch)
    outcome, = collector.finalize_due(epoch=1004)
    return expectation, bundle, outcome, tuple(collector.activity)


def test_evidence_comparison_and_replay(window):
    expected, bundle, outcome, activity = window
    result = build_outcome_assessment(*window)
    assert result.observed_fact.evidence_ref == "rust-activity:followup-a"
    assert result.observed_fact.delay_ms == 1000 and result.comparison == "matched"
    assert "mechanism_postcondition_not_observed" in result.confounders
    assert result.hypothesis_update == "unresolved"
    assert result == build_outcome_assessment(expected, bundle, outcome, activity + activity)
    # Controlled replay with a complete, unconfounded observation window.
    complete = replace(outcome, confounders=({"code": "source_ip_is_not_actor_identity"},))
    assert build_outcome_assessment(expected, bundle, complete, activity).hypothesis_update == "strengthened"
    other = build_outcome_assessment(replace(expected, minimum_delay_ms=1200), bundle, complete, activity)
    assert (other.comparison, other.hypothesis_update) == ("unexpected", "weakened")
    assert "actor_identity" in other.remaining_unknowns


def test_missing_or_unresolvable_is_never_negative_evidence(window):
    expected, bundle, outcome, activity = window
    for rows in ((), (replace(activity[-1], src_ip="192.0.2.1"),), (replace(activity[-1], epoch=1004),)):
        result = build_outcome_assessment(expected, bundle, outcome, rows)
        assert (result.observed_fact, result.comparison, result.hypothesis_update) == (None, "missing", "unresolved")
    with pytest.raises(ValueError, match="ambiguous_activity_reference"):
        build_outcome_assessment(*window[:3], activity + (replace(activity[-1], sid=123),))


def test_foreign_trace_environment_execution_or_subject_rejected(window):
    expected, bundle, outcome, activity = window
    for change in ({"trace_id": "different"}, {"environment_id": "external-peer"}, {"decision_id": "other"}):
        with pytest.raises(ValueError, match="unbound_prediction"):
            build_outcome_assessment(replace(expected, **change), bundle, outcome, activity)
    with pytest.raises(ValueError, match="unbound_g3_window"):
        build_outcome_assessment(expected, bundle, replace(outcome, execution_id="other"), activity)
    with pytest.raises(ValueError, match="source_scope_mismatch"):
        build_outcome_assessment(expected, bundle, replace(outcome, adversary_response={"src_ip": "192.0.2.8"}), activity)


def test_validator_rechecks_retained_inference_and_pre_action_time(window):
    assessment = build_outcome_assessment(*window)
    validate_outcome_assessment(assessment, *window)
    with pytest.raises(ValueError, match="assessment_evidence_mismatch"):
        validate_outcome_assessment(replace(assessment, hypothesis_update="strengthened"), *window)
    with pytest.raises(ValueError, match="prediction_not_pre_action"):
        build_outcome_assessment(replace(window[0], recorded_at_epoch=1001), *window[1:])
