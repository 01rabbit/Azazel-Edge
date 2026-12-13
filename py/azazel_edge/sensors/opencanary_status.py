"""Viewer projection of the in-box OpenCanary decision record (Edge #342)."""

from __future__ import annotations

import json
import math
import os
import stat
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

STATE_PATH = Path("/run/azazel-edge/opencanary_redirect_state.json")
MAX_RECORD_BYTES = 64 * 1024


def _decision_record(path: Path) -> dict:
    # A special file must never block the shared dashboard poll.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("invalid file type")
        raw = stream.read(MAX_RECORD_BYTES + 1)
    if len(raw) > MAX_RECORD_BYTES:
        raise ValueError("oversized record")
    record = json.loads(raw)
    if not isinstance(record, dict):
        raise ValueError("invalid record")
    return record


def _reference(value: object) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= 256 or not value.strip() or not value.isprintable():
        raise ValueError("invalid reference")
    return value


def redirect_status(path: Path | None = None, *, now: datetime | None = None) -> dict:
    """Read one snapshot. The producer's apply() records a decision, not execution."""
    retrieved = now if now is not None else datetime.now(timezone.utc)
    result = {
        "status": "unknown",
        "reason": "invalid_record",
        "source": "opencanary_redirect_state",
        # The writer provides an expiry, but no observation timestamp.
        "observed_at": None,
        "retrieved_at": retrieved.isoformat(),
        "expires_at": None,
        "remaining_seconds": None,
        "target_ip": None,
        "trace_id": None,
        "evidence_ids": [],
    }
    try:
        record = _decision_record(STATE_PATH if path is None else path)
        if not (record.get("ok") is True and record.get("redirect") is True
                and record.get("control_mode") == "opencanary_redirect"):
            return result
        raw_ip = record["target_ip"]
        if not isinstance(raw_ip, str) or "%" in raw_ip:
            return result
        target = str(ip_address(raw_ip))
        expires = datetime.fromisoformat(record["expires_at"].replace("Z", "+00:00"))
        if expires.tzinfo is None:
            return result
        trace = _reference(record["trace_id"])
        refs = record["evidence_ids"]
        if not isinstance(refs, list) or len(refs) > 128:
            return result
        evidence = [_reference(ref) for ref in refs]
        seconds = max(0, math.ceil((expires - retrieved).total_seconds()))
    except FileNotFoundError:
        return {**result, "status": "standby", "reason": "no_decision_record"}
    except PermissionError:
        return {**result, "reason": "permission_denied"}
    except OSError:
        return {**result, "reason": "read_error"}
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError, OverflowError):
        return result
    return {
        **result,
        "status": "unconfirmed" if seconds else "expired",
        "reason": "decision_only" if seconds else "decision_expired",
        "expires_at": expires.isoformat(),
        "remaining_seconds": seconds,
        "target_ip": target,
        "trace_id": trace,
        "evidence_ids": evidence,
    }
