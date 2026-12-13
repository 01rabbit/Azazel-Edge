"""Bounded viewer projection of an explicitly configured, external shadow peer.

Only the authenticated shadow transport publishes. The web process reads local
summaries; neither side can mark an active redirect or a live runtime here.
"""
from __future__ import annotations

import json
import logging
import os
import re
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path

LOG = logging.getLogger(__name__)
SCHEMA = "az06-shadow-observation/v1"
KINDS = ("heartbeat", "reconcile", "lifecycle")
STATES = {"heartbeat": {"shadow"}, "reconcile": {"consistent", "mismatch"},
          "lifecycle": {"shadow_accepted", "shadow_terminated"}}
MAX_AGE_SECONDS = 90  # Three default HeartbeatLoop intervals.
MAX_BYTES = 2048
ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")


def _id(value):
    return isinstance(value, str) and bool(ID.fullmatch(value))


def _time(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("invalid timestamp")
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.utcoffset() is None:
        raise ValueError("missing timezone")
    return stamp


def _write(path, record):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".peer-", delete=False) as stream:
            tmp = Path(stream.name)
            json.dump(record, stream, allow_nan=False)
            os.fchmod(stream.fileno(), 0o640)
        os.replace(tmp, path)
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)


def record_shadow_failure(expected_node, action, status):
    """Record loss of observation without treating the attempt as a new peer timestamp."""
    directory = os.environ.get("AZ06_OBSERVATION_DIR")
    if not directory or expected_node != os.environ.get("AZ06_NODE_ID") or not _id(expected_node):
        return
    if action not in ("heartbeat", "reconcile") or status not in ("unreachable", "invalid", "mismatch"):
        return
    try:
        _write(Path(directory) / (action + ".json"), {
            "schema": SCHEMA, "kind": action, "status": status, "node_id": expected_node,
            "observed_at": None, "retrieved_at": datetime.now(timezone.utc).isoformat(),
        })
    except OSError as exc:
        LOG.warning("External shadow observation unavailable (%s)", type(exc).__name__)


def record_shadow_response(expected_node, action, payload, response):
    """Observe a response *after* the transport verified signature/request/peer."""
    directory = os.environ.get("AZ06_OBSERVATION_DIR")
    if not directory or os.environ.get("AZ06_NODE_ID") != expected_node:
        return
    if action not in ("heartbeat", "reconcile", "activate", "terminate") or not _id(expected_node):
        return
    kind = action if action in ("heartbeat", "reconcile") else "lifecycle"
    result = response.get("result")
    try:
        if (response.get("authority") != "descriptive_only" or response.get("enforcement_applied") is not False
                or response.get("az06_node_id") != expected_node or not isinstance(result, dict)):
            raise ValueError("invalid envelope")
        observed = response.get("responded_at")
        _time(observed)
        record = {"schema": SCHEMA, "node_id": expected_node, "kind": kind, "status": "invalid",
                  "observed_at": observed, "retrieved_at": datetime.now(timezone.utc).isoformat()}
        if response.get("status") == "ok":
            if action == "heartbeat" and result.get("node_id") == expected_node:
                if result.get("edge_sequence") == payload.get("edge_sequence"):
                    record["status"] = "shadow"
            elif action == "reconcile" and result.get("node_id") == expected_node:
                consistent = result.get("divergence", {}).get("consistent")
                if isinstance(consistent, bool):
                    record["status"] = "consistent" if consistent else "mismatch"
            elif kind == "lifecycle":
                decision = payload.get("decision", {})
                decision_id = decision.get("decision_id")
                env = payload.get("environment_id")
                simulated = "terminated" if action == "terminate" else "active"
                if (_id(env) and result.get("environment_id") == env and _id(decision_id)
                        and result.get("decision_id") == decision_id
                        and result.get("status") == "shadow_accepted" and result.get("simulated_state") == simulated
                        and result.get("live_execution") is False and result.get("enforcement_applied") is False):
                    record.update(status="shadow_terminated" if action == "terminate" else "shadow_accepted",
                                  environment_id=env, decision_id=decision_id)
    except (AttributeError, TypeError, ValueError) as exc:
        LOG.warning("Invalid external shadow observation (%s)", type(exc).__name__)
        record = {"schema": SCHEMA, "node_id": expected_node, "kind": kind, "status": "invalid",
                  "observed_at": None, "retrieved_at": datetime.now(timezone.utc).isoformat()}
    try:
        _write(Path(directory) / (kind + ".json"), record)
    except OSError as exc:
        # An optional viewer must not change the verified transport result.
        LOG.warning("External shadow observation unavailable (%s)", type(exc).__name__)


def _read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES or info.st_mode & 0o022:
            raise ValueError("invalid observation source")
        data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("oversized observation")
        return json.loads(data)


def peer_status(*, now=None):
    directory, node = os.environ.get("AZ06_OBSERVATION_DIR"), os.environ.get("AZ06_NODE_ID")
    view = {"status": "unconfigured", "source": "az06_shadow", "node_id": None,
            "heartbeat": None, "reconcile": None, "lifecycle": None, "live_confirmed": False}
    if not directory or not node:
        return view
    if not _id(node):
        return dict(view, status="invalid")
    view.update(status="unobserved", node_id=node)
    now = now or datetime.now(timezone.utc)
    for kind in KINDS:
        try:
            record = _read(Path(directory) / (kind + ".json"))
            if not isinstance(record, dict) or record.get("schema") != SCHEMA or record.get("kind") != kind:
                raise ValueError("invalid record")
            if record.get("node_id") != node:
                view[kind] = {"status": "mismatch"}
                continue
            status = record.get("status")
            if kind != "lifecycle" and status in ("unreachable", "invalid", "mismatch") and record.get("observed_at") is None:
                view[kind] = {"status": status, "retrieved_at": _time(record["retrieved_at"]).isoformat()}
                continue
            if status not in STATES[kind]:
                raise ValueError("unknown observation")
            observed, retrieved = _time(record["observed_at"]), _time(record["retrieved_at"])
            age = (now - observed).total_seconds()
            if age < -5 or (now - retrieved).total_seconds() < -5 or (observed - retrieved).total_seconds() > 5:
                raise ValueError("invalid observation time")
            entry = {"status": status, "observed_at": observed.isoformat(), "retrieved_at": retrieved.isoformat()}
            if kind == "lifecycle":
                for key in ("environment_id", "decision_id"):
                    if not _id(record.get(key)):
                        raise ValueError("unbound lifecycle")
                    entry[key] = record[key]
            elif age > MAX_AGE_SECONDS:
                entry["status"] = "stale"
            view[kind] = entry
        except FileNotFoundError:
            continue
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            view[kind] = {"status": "invalid"}

    statuses = {entry["status"] for kind in KINDS if (entry := view[kind])}
    if "mismatch" in statuses:
        view["status"] = "mismatch"
    elif "invalid" in statuses:
        view["status"] = "invalid"
    elif "unreachable" in statuses:
        view["status"] = "unreachable"
    elif "stale" in statuses:
        view["status"] = "stale"
    elif "shadow" in statuses:
        view["status"] = "shadow"
    return view
