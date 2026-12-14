"""Queue a minimized Knowledge reaction from a finalized G3 observation."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
from functools import partial
from urllib.parse import urlsplit
from pathlib import Path
import os
import signal
import stat
import logging
import json
import math
import re

from azazel_edge.integrations.reaction_delivery import ReactionDelivery
from .contracts import ActionExecutionReceipt, ExecutionStatus, OutcomeRecord


def offer_observed_window(
    delivery: ReactionDelivery, receipt: ActionExecutionReceipt, outcome: OutcomeRecord,
    *, edge_id: str, session_key: str | None = None,
) -> bool:
    """Use the provider-derived session key or an explicitly supplied binding."""
    provider_key = receipt.applied_parameters.get("reaction_session_key")
    if provider_key != outcome.observation_window.get("reaction_session_key"):
        return False
    if provider_key is not None and session_key is not None and provider_key != session_key:
        return False
    if session_key is None:
        session_key = provider_key
    if not all(isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", key) for key in (edge_id, session_key)):
        return False
    if receipt.status is not ExecutionStatus.APPLIED or receipt.action_kind not in {"throttle", "redirect", "isolate"}:
        return False
    if receipt.producer != "azazel_edge.outcome.rust_adapter" or outcome.producer != "azazel_edge.outcome.telemetry_g3":
        return False
    if (receipt.execution_id, receipt.decision_id, receipt.incident_id) != (outcome.execution_id, outcome.decision_id, outcome.incident_id):
        return False
    window = outcome.observation_window
    if not receipt.completed_at or receipt.completed_at != window.get("provider_completed_at"):
        return False
    if not receipt.provider_evidence_refs or not set(receipt.provider_evidence_refs).issubset(outcome.evidence_refs):
        return False
    start = window.get("action_observed_epoch")
    end = window.get("effective_end_epoch")
    if not all(type(t) in (float, int) and math.isfinite(t) for t in (start, end)):
        return False
    applied = datetime.fromisoformat(receipt.completed_at)
    if applied.tzinfo is None or applied.timestamp() > start:
        return False
    duration = end - start
    if duration < 1 or not float(duration).is_integer():
        return False
    # G3 measures source-scoped activity. Counts alone establish no behavioral class.
    record = {
        "edge_id": edge_id, "actor_key": session_key,
        "action_applied": receipt.action_kind, "applied_at": receipt.completed_at,
        "reaction": "unknown", "reaction_window_s": int(duration),
        "evidence_refs": [receipt.decision_id, receipt.action_id, receipt.execution_id,
                          outcome.outcome_id, *receipt.provider_evidence_refs],
    }
    line = json.dumps(record, separators=(",", ":")).encode() + b"\n"
    return delivery.offer(line)


@contextmanager
def service_reaction_sink(host: str | None, token_file: Path | None, edge_id: str | None):
    """Own the optional worker for one foreground collector invocation."""
    if host is None and token_file is None and edge_id is None:
        yield None
        return
    if not host or not token_file or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", edge_id or ""):
        raise ValueError("reaction delivery requires a host, private token file and Edge ID")
    with os.fdopen(os.open(token_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("reaction token must be a private regular file")
        token = stream.read(4097).rstrip(b"\r\n")
    if not re.fullmatch(rb"[!-~]{1,4095}", token):
        raise ValueError("invalid reaction token")
    endpoint = urlsplit("https://" + host)
    if not endpoint.hostname or endpoint.username is not None or endpoint.path or endpoint.query or endpoint.fragment:
        raise ValueError("reaction endpoint requires a host and optional port")
    if endpoint.port == 0:
        raise ValueError("invalid reaction endpoint port")
    delivery = ReactionDelivery(host, token.decode("ascii"))

    def terminate(signum, frame):
        raise SystemExit(0)

    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        delivery.start()
        yield partial(offer_observed_window, delivery, edge_id=edge_id)
    finally:
        signal.signal(signal.SIGTERM, previous)
        stopped = delivery.stop()
        logging.getLogger(__name__).info("reaction delivery stopped=%s counts=%s", stopped, delivery.stats())
