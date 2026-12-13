"""Bounded handoff from a reaction producer to a single delivery worker."""

from __future__ import annotations

from collections import Counter, deque
from http.client import HTTPException, HTTPSConnection
from threading import Condition, Thread


class ReactionDelivery:
    """Offer prevalidated v1 NDJSON lines. Call drain_one from a separate worker."""

    def __init__(self, host: str, token: str, *, capacity: int = 64):
        if not 1 <= capacity <= 1024:
            raise ValueError("capacity outside supported range")
        self._host = host
        self._token = token
        self._capacity = capacity
        self._pending: deque[bytes] = deque()
        self._ready = Condition()
        self._closed = False
        self._worker: Thread | None = None
        self._counts: Counter[str] = Counter()

    def offer(self, line: bytes) -> bool:
        with self._ready:
            if self._closed:
                self._counts["closed"] += 1
                return False
            if not isinstance(line, bytes) or not 1 < len(line) <= 16384 or not line.endswith(b"\n") or b"\n" in line[:-1]:
                self._counts["invalid"] += 1
                return False
            if len(self._pending) >= self._capacity:
                self._counts["overflow"] += 1
                return False
            self._pending.append(line)
            self._ready.notify()
            return True

    def start(self) -> None:
        """Start the sole background consumer. Repeated starts are idempotent."""
        with self._ready:
            if self._closed:
                raise RuntimeError("reaction delivery has stopped")
            if self._worker is None:
                worker = Thread(target=self._run, name="knowledge-reactions", daemon=True)
                worker.start()
                self._worker = worker

    def _run(self) -> None:
        while True:
            with self._ready:
                self._ready.wait_for(lambda: self._closed or self._pending)
                if self._closed:
                    return
            self.drain_one()

    def stop(self, timeout: float = 3.0) -> bool:
        """Close admission, discard queued lines and wait up to timeout for in-flight I/O."""
        with self._ready:
            self._closed = True
            if self._pending:
                self._counts["shutdown_dropped"] += len(self._pending)
                self._pending.clear()
            self._ready.notify_all()
            worker = self._worker
        if worker is None:
            return True
        worker.join(timeout)
        return not worker.is_alive()

    def drain_one(self) -> bool:
        """Attempt one delivery. A failed attempt is counted and discarded."""
        with self._ready:
            if not self._pending:
                return False
            line = self._pending.popleft()

        connection = None
        try:
            connection = HTTPSConnection(self._host, timeout=2)
            connection.request("POST", "/v1/reactions", body=line, headers={
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/x-ndjson",
            })
            accepted = connection.getresponse().status == 202
        except (HTTPException, OSError, ValueError):
            accepted = False
        finally:
            if connection is not None:
                connection.close()
        with self._ready:
            self._counts["accepted" if accepted else "delivery_failed"] += 1
        return True

    def stats(self) -> dict[str, int]:
        with self._ready:
            return {**self._counts, "pending": len(self._pending)}
