"""Attach minimized trace recording to the governed model worker."""
from functools import lru_cache
import os
from pathlib import Path
import sqlite3
import stat

from .mio_trace_recorder import has_symlink_parent, load_trace_audit_config, open_trace_audit


class TraceUnavailable(RuntimeError):
    """The worker cannot durably record this advisory."""


def _reserve_epoch(path: Path) -> int:
    # SQLite commits this one counter before any ticket is issued. A crash can
    # skip an epoch but cannot reissue a previously used ticket.
    directory = path.parent.stat()
    if (has_symlink_parent(str(path)) or directory.st_uid != os.geteuid()
            or directory.st_mode & 0o022):
        raise TraceUnavailable()
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise TraceUnavailable()
    finally:
        os.close(fd)
    db = sqlite3.connect(path, timeout=0)
    try:
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='coordinator'").fetchone():
            db.execute("CREATE TABLE coordinator (id INTEGER PRIMARY KEY CHECK(id=1), epoch INTEGER NOT NULL)")
            db.execute("INSERT INTO coordinator VALUES (1, 0)")
        row = db.execute("SELECT epoch FROM coordinator WHERE id=1").fetchone()
        if row is None:
            raise TraceUnavailable()
        epoch = row[0]
        if type(epoch) is not int or not 0 <= epoch < 999999999:
            raise TraceUnavailable()
        db.execute("UPDATE coordinator SET epoch=? WHERE id=1", (epoch + 1,))
        db.commit()
        return epoch + 1
    finally:
        db.close()


@lru_cache(maxsize=1)
def _worker(config_path):
    config = load_trace_audit_config(config_path)
    recorder = open_trace_audit(config)
    if recorder is None:
        return None
    from azazel_mio.lifecycle import ReasoningCoordinator
    epoch = _reserve_epoch(Path(config.path + ".epoch.sqlite3"))
    return ReasoningCoordinator(epoch=epoch), recorder


class _RecordedCycle:
    """A per-call frame binding over the worker's shared coordinator."""

    def __init__(self, coordinator, recorder):
        self.coordinator = coordinator
        self.recorder = recorder
        self.cancel_check = coordinator.cancel_check
        self.stale_check = coordinator.stale_check
        self.cancel_ticket = coordinator.cancel_ticket

    def begin(self, frame):
        self.frame = frame
        return self.coordinator.begin(frame)

    def complete(self, ticket, outcome):
        if not self.recorder.record(ticket=ticket, outcome=outcome, frame=self.frame,
                                    cycle_status="prepublication"):
            raise TraceUnavailable()
        return self.coordinator.complete(ticket, outcome)


def governed_trace_cycle():
    try:
        worker = _worker(str(Path("/etc").resolve() / "azazel-edge/mio_trace_audit.json"))
    except (ValueError, OSError, sqlite3.Error):
        raise TraceUnavailable() from None
    return _RecordedCycle(*worker) if worker is not None else None
