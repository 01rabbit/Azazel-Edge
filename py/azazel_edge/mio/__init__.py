from .broker import (
    CapabilityBroker,
    CapabilityBrokerError,
    CapabilitySpec,
    CapabilityStatus,
    CapabilityUnavailable,
    ParamSpec,
)
from .contracts import (
    DEFENSIVE_STATES,
    HypothesisStatus,
    MioCapabilityRequest,
    MioCapabilityResult,
    MioEvidenceGap,
    MioHypothesis,
    MioRecommendation,
    MioSituationFrame,
    ReasoningState,
)
from .frame_builder import MioSituationFrameBuilder
from .grounding import GroundingResult, GroundingValidator
from .model_adapter import (
    GovernedMioModelAdapter,
    MioModelBlocked,
    MioModelError,
    MioModelUnavailable,
    OllamaStructuredTransport,
)
from .claim_audit import ClaimAudit, ClaimAuditRecord, audit_claims
from .evidence_gap_scoring import GapScore, score_evidence_gaps
from .playbook import (
    DEFAULT_PLAYBOOKS,
    GENERIC_PLAYBOOK,
    PlaybookSelection,
    PromptCompiler,
    ReasoningPlaybook,
    playbook_digest,
    guard_selection,
    reasoning_provenance,
    select_playbook,
    selection_rules_digest,
    template_digest,
    validate_playbook,
    verify_generic_fallback,
)
from .reasoning import BoundedReasoningLoop, ReasoningBudget, ReasoningOutcome
from .replay import ReplayFixture, run_replay, run_selected
from .evaluation import EvaluationScenario, evaluate_scenario, load_scenarios
from .resource_profile import ResourceSample, ResourceTimer
from .trace import ReasoningTrace, ReasoningTraceEvent

__all__ = [
    "BoundedReasoningLoop",
    "CapabilityBroker",
    "CapabilityBrokerError",
    "CapabilitySpec",
    "CapabilityStatus",
    "CapabilityUnavailable",
    "ParamSpec",
    "DEFAULT_PLAYBOOKS",
    "DEFENSIVE_STATES",
    "GovernedMioModelAdapter",
    "GroundingResult",
    "GroundingValidator",
    "HypothesisStatus",
    "MioCapabilityRequest",
    "MioCapabilityResult",
    "MioEvidenceGap",
    "MioHypothesis",
    "MioModelBlocked",
    "MioModelError",
    "MioModelUnavailable",
    "MioRecommendation",
    "MioSituationFrame",
    "MioSituationFrameBuilder",
    "OllamaStructuredTransport",
    "PromptCompiler",
    "ReasoningBudget",
    "ReasoningOutcome",
    "ReasoningPlaybook",
    "ReasoningState",
    "ReasoningTrace",
    "ReasoningTraceEvent",
    "ReplayFixture",
    "EvaluationScenario",
    "evaluate_scenario",
    "load_scenarios",
    "ResourceSample",
    "ResourceTimer",
    "run_replay",
    "run_selected",
    "ClaimAudit",
    "ClaimAuditRecord",
    "audit_claims",
    "GapScore",
    "score_evidence_gaps",
    "GENERIC_PLAYBOOK",
    "PlaybookSelection",
    "playbook_digest",
    "reasoning_provenance",
    "select_playbook",
    "guard_selection",
    "selection_rules_digest",
    "template_digest",
    "validate_playbook",
    "verify_generic_fallback",
]


def __getattr__(name):
    # Compatibility for consumers of the transition to the installed audit
    # adapter. Replay-only users do not initialize the product adapter.
    if name == "governed_trace":
        import azazel_edge.audit.governed_mio_trace as governed_trace
        return governed_trace
    raise AttributeError(name)
