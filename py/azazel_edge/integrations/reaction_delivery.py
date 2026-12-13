"""Bounded handoff from a reaction producer to a single delivery worker."""

from __future__ import annotations

from collections import Counter, deque
from http.client import HTTPException, HTTPSConnection
from threading import Lock


class ReactionDelivery:
    """Offer prevalidated v1 NDJSON lines. Call drain_one from a separate worker."""

    def __init__(self, host: str, token: str, *, capacity: int = 64):
        if not 1 <= capacity <= 1024:
            raise ValueError("capacity outside supported range")
        self._host = host
        self._token = token
        self._capacity = capacity
        self._pending: deque[bytes] = deque()
        self._lock = Lock()
        self._counts: Counter[str] = Counter()

    def offer(self, line: bytes) -> bool:
        with self._lock:
            if not isinstance(line, bytes) or not 1 < len(line) <= 16384 or not line.endswith(b"\n") or b"\n" in line[:-1]:
                self._counts["invalid"] += 1
                return False
            if len(self._pending) >= self._capacity:
                self._counts["overflow"] += 1
                return False
            self._pending.append(line)
            return True

    def drain_one(self) -> bool:
        """Attempt one delivery. A failed attempt is counted and discarded."""
        with self._lock:
            if not self._pending:
                return False
            line = self._pending.popleft()

        connection = HTTPSConnection(self._host, timeout=2)
        try:
            connection.request("POST", "/v1/reactions", body=line, headers={
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/x-ndjson",
            })
            accepted = connection.getresponse().status == 202
        except (HTTPException, OSError):
            accepted = False
        finally:
            connection.close()
        with self._lock:
            self._counts["accepted" if accepted else "delivery_failed"] += 1
        return True

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {**self._counts, "pending": len(self._pending)}
