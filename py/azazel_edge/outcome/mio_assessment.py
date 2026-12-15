"""Edge-local comparison of a pre-action prediction and finalized G3 evidence."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import math
import re
from typing import Sequence

from .contracts import ExecutionStatus, OutcomeRecord, ShadowRecordBundle
from .telemetry import ActivityEvent


@dataclass(frozen=True)
class FollowupExpectation:
    """A pre-action hypothesis predicts a source-scoped follow-up after a delay."""
    hypothesis_id: str
    trace_id: str
    decision_id: str
    minimum_delay_ms: int
    recorded_at_epoch: float
    environment_id: str | None = None


@dataclass(frozen=True)
class FollowupFact:
    delay_ms: float
    evidence_ref: str


@dataclass(frozen=True)
class MioOutcomeAssessment:
    assessment_id: str
    expectation: FollowupExpectation
    outcome_id: str
    execution_id: str
    observed_fact: FollowupFact | None
    comparison: str
    hypothesis_update: str
    confounders: tuple[str, ...]
    remaining_unknowns: tuple[str, ...]
    provenance: str = "edge_local_g3_comparison_v1"


def _finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def build_outcome_assessment(expectation: FollowupExpectation, bundle: ShadowRecordBundle,
                             outcome: OutcomeRecord, activity: Sequence[ActivityEvent]) -> MioOutcomeAssessment:
    """Compare one preregistered prediction. This function never sends a fact or performs I/O."""
    c, receipt = bundle.correlation, bundle.execution
    if (type(expectation.hypothesis_id) is not str or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", expectation.hypothesis_id)
            or type(expectation.minimum_delay_ms) is not int or expectation.minimum_delay_ms < 0
            or not expectation.trace_id or expectation.trace_id != c.reasoning_trace_id
            or expectation.decision_id != c.decision_id or expectation.environment_id is not None):
        raise ValueError("unbound_prediction")
    requested = datetime.fromisoformat(receipt.requested_at)
    if (not _finite(expectation.recorded_at_epoch) or requested.tzinfo is None
            or expectation.recorded_at_epoch >= requested.timestamp()):
        raise ValueError("prediction_not_pre_action")
    binding = (c.incident_id, c.decision_id, c.execution_id)
    if (receipt.status is not ExecutionStatus.APPLIED or receipt.producer != "azazel_edge.outcome.rust_adapter"
            or outcome.producer != "azazel_edge.outcome.telemetry_g3"
            or binding != (receipt.incident_id, receipt.decision_id, receipt.execution_id)
            or binding != (outcome.incident_id, outcome.decision_id, outcome.execution_id)
            or c.action_id != receipt.action_id or c.mechanism_id != outcome.mechanism_id
            or not receipt.provider_evidence_refs or not set(receipt.provider_evidence_refs) <= set(outcome.evidence_refs)):
        raise ValueError("unbound_g3_window")
    window = outcome.observation_window
    start, end = window.get("action_observed_epoch"), window.get("effective_end_epoch")
    if not (_finite(start) and _finite(end) and start <= end):
        raise ValueError("invalid_observation_window")
    if len(activity) > 8192:
        raise ValueError("activity_budget_exceeded")
    codes = {row["code"] for row in outcome.confounders}
    if outcome.termination_reason != "observation_window_elapsed" or outcome.telemetry_coverage.get("window_truncated_by_release"):
        codes.add("terminated_early")
    if not receipt.completed_at or receipt.completed_at != window.get("provider_completed_at"):
        codes.add("provider_execution_timestamp_unavailable")
    else:
        completed = datetime.fromisoformat(receipt.completed_at)
        if completed.tzinfo is None or completed.timestamp() > start:
            raise ValueError("provider_time_mismatch")

    response = outcome.adversary_response
    refs = {ref for ref in outcome.evidence_refs if ref.startswith("rust-activity:")}
    seen = {}
    for event in activity:
        if event.evidence_ref not in refs:
            continue
        if event.evidence_ref in seen and seen[event.evidence_ref] != event:
            raise ValueError("ambiguous_activity_reference")
        seen[event.evidence_ref] = event
    subject = response.get("src_ip")
    receipt_subject = receipt.scope.get("source_ip") or receipt.scope.get("decision_subject_ip") or receipt.scope.get("subject_ip")
    if subject != receipt_subject:
        raise ValueError("source_scope_mismatch")
    post = [event for event in seen.values() if event.src_ip == subject and _finite(event.epoch) and start <= event.epoch <= end]
    count = outcome.post_metrics.get("source_ip_event_count")
    fact = None
    if outcome.telemetry_coverage.get("post_sample_ratio") != 1:
        codes.add("incomplete_post_coverage")
    if (subject and response.get("correlation_scope") == "source_ip" and type(count) is int
            and count == response.get("post_event_count") == outcome.telemetry_coverage.get("post_activity_count")
            and count == len(post) and count > 0 and refs == seen.keys()):
        first = min(post, key=lambda event: (event.epoch, event.evidence_ref))
        delay = (first.epoch - start) * 1000
        reported = response.get("first_followup_event_ms")
        if _finite(reported) and delay == reported:
            fact = FollowupFact(delay, first.evidence_ref)
    comparison = "missing" if fact is None else (
        "matched" if fact.delay_ms >= expectation.minimum_delay_ms else "unexpected")
    update = "unresolved"
    if fact and not (codes - {"source_ip_is_not_actor_identity"}):
        update = "strengthened" if comparison == "matched" else "weakened"
    identity = (expectation.trace_id, expectation.decision_id, expectation.hypothesis_id,
                expectation.minimum_delay_ms, expectation.recorded_at_epoch, outcome.outcome_id)
    digest = hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
    return MioOutcomeAssessment("assessment-" + digest, expectation, outcome.outcome_id, receipt.execution_id,
                                fact, comparison, update, tuple(sorted(codes)),
                                ("actor_identity", "intent", "causal_effect"))

def validate_outcome_assessment(assessment: MioOutcomeAssessment, expectation: FollowupExpectation,
                                bundle: ShadowRecordBundle, outcome: OutcomeRecord,
                                activity: Sequence[ActivityEvent]) -> None:
    """Verify a retained assessment against the independently supplied prediction and source rows."""
    if assessment != build_outcome_assessment(expectation, bundle, outcome, activity):
        raise ValueError("assessment_evidence_mismatch")
