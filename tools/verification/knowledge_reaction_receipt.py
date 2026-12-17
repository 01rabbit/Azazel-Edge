"""Replay a retained single-window #305 receipt offline. Run with PYTHONPATH=py."""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from azazel_edge.outcome.adapter import from_rust_event
from azazel_edge.outcome.journal import _outcome
from azazel_edge.outcome.reaction_export import offer_observed_window


class ReceiverComparison:
    def __init__(self, row):
        self.expected = dict(row)
        del self.expected["trust_tier"]

    def offer(self, line):
        actual = json.loads(line)
        expected = self.expected.copy()
        for record in (actual, expected):
            instant = datetime.fromisoformat(record["applied_at"])
            if instant.utcoffset() is None:
                raise ValueError("applied_at must identify a timezone-aware instant")
            record["applied_at"] = instant.astimezone(timezone.utc).isoformat()
        # JSON equality must distinguish booleans from numbers on both sides.
        return json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


def verify(directory, edge_id):
    hashes = json.loads((directory / "result.json").read_bytes())["source_sha256"]
    files = {}
    for name in ("knowledge-row.json", "g3.jsonl", "normalized.jsonl", "provider-audit.jsonl"):
        raw = (directory / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != hashes[name]:
            raise ValueError(f"saved digest mismatch for {name}")
        files[name] = raw
    receiver = ReceiverComparison(json.loads(files["knowledge-row.json"]))
    outcome = _outcome(json.loads(files["g3.jsonl"])["outcome"])
    for name in ("normalized.jsonl", "provider-audit.jsonl"):
        events = map(json.loads, files[name].splitlines())
        receipts = [from_rust_event(event).execution for event in events
                    if event.get("pipeline") == "rust_event_engine_v1"]
        if len(receipts) != 1 or not offer_observed_window(
            receiver, receipts[0], outcome, edge_id=edge_id
        ):
            raise ValueError(f"{name} does not reproduce the receiver row")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--edge-id", required=True, help="configured reporting Edge identity")
    args = parser.parse_args()
    verify(args.directory, args.edge_id)
    print("Both saved execution records reproduce the Knowledge reaction.")
