#!/usr/bin/env python3
"""Verify a pinned Edge release handoff and prepare the strict Nexus Edge slot."""

from __future__ import annotations

import argparse
import ctypes
import errno
import io
import json
import os
import re
import tarfile
import tempfile
from pathlib import Path

from nexus_core_licenses import sha256

_MAX_WRAPPER_BYTES = 16 * 1024 * 1024


def _write_file(path: Path, data: bytes) -> None:
    with path.open("xb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish_directory(staging: Path, destination: Path) -> None:
    # Linux renameat2 guarantees atomic publication without clobbering an
    # existing directory, including an empty directory created concurrently.
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError as exc:
        raise OSError(errno.ENOSYS, "safe acquisition requires Linux renameat2") from exc
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    at_cwd, no_replace = -100, 1
    if rename(at_cwd, os.fsencode(staging), at_cwd, os.fsencode(destination), no_replace) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), str(destination))


def acquire(release: Path, expected_digest: str, destination: Path) -> Path:
    name = re.fullmatch(
        r"(azazel-edge-core-[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?"
        r"(?:\+[a-zA-Z0-9.-]+)?-(?:x86_64|aarch64))\.release\.tar\.gz",
        release.name,
    )
    if name is None:
        raise ValueError("unrecognized Edge release filename")
    if not re.fullmatch(r"[a-f0-9]{64}", expected_digest):
        raise ValueError("provide the trusted release SHA-256 as 64 lowercase hex characters")
    with release.open("rb") as handle:
        data = handle.read(_MAX_WRAPPER_BYTES + 1)
    if len(data) > _MAX_WRAPPER_BYTES or sha256(data) != expected_digest:
        raise ValueError("release size or trusted digest check failed")
    stem = name[1]
    payload, manifest, licenses = (
        f"{stem}.tar.gz", f"{stem}.manifest.json", f"{stem}.licenses.tar.gz"
    )
    checksum = f"{stem}.SHA256SUMS"
    required = {payload, manifest, licenses, checksum}
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        remaining = _MAX_WRAPPER_BYTES
        for member in archive:
            if (member.name not in required or member.name in files
                    or member.type != tarfile.REGTYPE or member.issparse()
                    or not 0 < member.size <= remaining):
                raise ValueError(f"unexpected, duplicate or unsupported release member: {member.name!r}")
            stream = archive.extractfile(member)
            assert stream is not None
            files[member.name] = stream.read()
            remaining -= member.size
    if set(files) != required:
        raise ValueError("release is missing a required member")
    expected_index = "".join(
        f"{sha256(files[path])}  {path}\n" for path in (payload, manifest, licenses)
    )
    if files[checksum] != expected_index.encode():
        raise ValueError("release member hashes do not match the release checksum list")
    metadata = json.loads(files[manifest])
    if metadata["artifact"] != payload or metadata["digest"] != f"sha256:{sha256(files[payload])}":
        raise ValueError("Edge manifest does not bind the included payload")
    with tempfile.TemporaryDirectory(prefix=".azazel-edge-acquisition-", dir=destination.parent) as private:
        staging = Path(private)
        slot = staging / "edge-slot"
        slot.mkdir()
        for path in (payload, manifest):
            _write_file(slot / path, files[path])
        for path in (licenses, checksum):
            _write_file(staging / path, files[path])
        _sync_dir(slot)
        _sync_dir(staging)
        _publish_directory(staging, destination)
        _sync_dir(destination.parent)
    return destination / "edge-slot"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path)
    parser.add_argument("expected_sha256")
    parser.add_argument("new_destination", type=Path)
    args = parser.parse_args()
    try:
        print(acquire(args.release, args.expected_sha256, args.new_destination))
    except (OSError, ValueError, KeyError, tarfile.TarError) as exc:
        parser.exit(2, f"refused: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
