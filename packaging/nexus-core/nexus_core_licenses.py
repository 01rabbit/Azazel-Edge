"""Original license files for the locked Rust inputs to an Edge Core release."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import tomllib
from pathlib import Path, PurePosixPath


class LicenseError(Exception):
    """A required license or its source identity could not be verified."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def relative_path(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if (path.is_absolute() or str(path) != value or not path.parts
            or any(part in (".", "..") or "\\" in part for part in path.parts)):
        raise LicenseError(f"noncanonical license or source path: {value!r}")
    return path


def _notice_kind(path: PurePosixPath) -> bool:
    return bool(re.match(r"(licen[cs]e|copying|unlicense)([._-]|$)", path.name, re.I)
                or {"license", "licenses"}.intersection(part.lower() for part in path.parts[:-1]))


def _registry_inputs(lock: bytes) -> list[dict]:
    return [p for p in tomllib.loads(lock.decode("utf-8"))["package"]
            if p["name"] != "azazel-edge-core" or "source" in p]


def _cargo_registry() -> Path:
    return Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo").resolve() / "registry/cache"


def _crate_bytes(cache: Path, package: dict) -> tuple[str, bytes]:
    name, version = package["name"], package["version"]
    stem = f"{name}-{version}"
    if (package.get("source") != "registry+https://github.com/rust-lang/crates.io-index"
            or re.fullmatch(r"[a-zA-Z0-9_-]+", name) is None
            or re.fullmatch(r"[a-zA-Z0-9.+-]+", version) is None):
        raise LicenseError(f"{stem} has an unsupported source or package identity")
    for candidate in sorted(cache.glob(f"*/{stem}.crate")):
        if candidate.resolve() != candidate.absolute() or not candidate.is_file():
            continue
        raw = candidate.read_bytes()
        if sha256(raw) == package.get("checksum"):
            return stem, raw
    raise LicenseError(f"no cached {stem}.crate matches Cargo.lock; run cargo fetch --locked")


def _crate_members(source: tarfile.TarFile, stem: str) -> list[tarfile.TarInfo]:
    members = source.getmembers()
    seen = set()
    for entry in members:
        path = relative_path(entry.name)
        if (path.parts[0] != stem or path in seen
                or (not entry.isdir() and (not entry.isfile() or entry.issparse()))):
            raise LicenseError(f"{stem} has a duplicate, out-of-tree or unsupported archive member")
        seen.add(path)
    return members


def stage_locked_registry(root: Path, vendor: Path) -> None:
    """Build Cargo's private directory source only from lock-verified archives."""
    cache = _cargo_registry()
    lock = (root / "rust/azazel-edge-core/Cargo.lock").read_bytes()
    vendor.mkdir()
    for package in _registry_inputs(lock):
        stem, raw = _crate_bytes(cache, package)
        folder = vendor / stem
        folder.mkdir()
        hashes = {}
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            for entry in _crate_members(archive, stem):
                if not entry.isfile():
                    continue
                relative = PurePosixPath(entry.name).relative_to(stem)
                if relative == PurePosixPath(".cargo-checksum.json"):
                    raise LicenseError(f"{stem} includes a reserved vendored checksum file")
                stream = archive.extractfile(entry)
                assert stream is not None
                data = stream.read()
                destination = folder / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
                destination.chmod(entry.mode & 0o777)
                hashes[str(relative)] = sha256(data)
        (folder / ".cargo-checksum.json").write_text(
            json.dumps({"package": package["checksum"], "files": hashes}, sort_keys=True),
            encoding="utf-8",
        )


def _crate_notices(cache: Path, package: dict) -> tuple[dict, dict[str, bytes]]:
    name, version = package["name"], package["version"]
    stem, raw = _crate_bytes(cache, package)
    notices = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as source:
        members = _crate_members(source, stem)
        cargo = source.extractfile(f"{stem}/Cargo.toml")
        if cargo is None:
            raise LicenseError(f"{stem} has no Cargo.toml")
        metadata = tomllib.loads(cargo.read().decode("utf-8"))["package"]
        if (metadata.get("name"), metadata.get("version")) != (name, version):
            raise LicenseError(f"{stem} has inconsistent Cargo.toml identity")
        declared_file = metadata.get("license-file")
        if declared_file:
            relative_path(declared_file)
        has_license = False
        for entry in members:
            path = PurePosixPath(entry.name)
            if not entry.isfile() or len(path.parts) < 2:
                continue
            relative = path.relative_to(stem)
            license_text = str(relative) == declared_file or _notice_kind(relative)
            if license_text or re.match(r"(notice|copyright|authors)([._-]|$)", relative.name, re.I):
                contents = source.extractfile(entry)
                assert contents is not None
                data = contents.read()
                if data.strip():
                    notices[f"crates/{stem}/{relative}"] = data
                    has_license |= license_text
        if (not has_license or (not metadata.get("license") and not declared_file)
                or (declared_file and f"crates/{stem}/{declared_file}" not in notices)):
            raise LicenseError(f"{stem} lacks its original license text")
    return {
        "name": name,
        "version": version,
        "source": f"https://static.crates.io/crates/{name}/{stem}.crate",
        "sha256": package["checksum"],
        "license": metadata.get("license"),
        "license_file": declared_file,
        "notices": sorted(notices),
    }, notices


def _standard_library_notices(root: Path, binary: bytes) -> tuple[dict, dict[str, bytes]]:
    rustc = "rustc"
    compiler = subprocess.check_output([rustc, "--version", "--verbose"], cwd=root, text=True, timeout=30)
    version = compiler.splitlines()[0].removeprefix("rustc ")
    if ("rustc version " + version).encode("utf-8") + b"\0" not in binary:
        raise LicenseError("the payload compiler does not match the active rustc toolchain")
    host = re.search(r"^host: ([a-zA-Z0-9_-]+)$", compiler, re.M)
    if host is None:
        raise LicenseError("the active rustc toolchain did not report a host")
    sysroot = Path(subprocess.check_output(
        [rustc, "--print", "sysroot"], cwd=root, text=True, timeout=30
    ).strip()).resolve(strict=True)
    manifest = sysroot / f"lib/rustlib/manifest-rustc-{host[1]}"
    if manifest.resolve() != manifest or not manifest.is_file():
        raise LicenseError("the active toolchain lacks the rustc component manifest")
    docs = "share/doc/rust/"
    copyright_file = "COPYRIGHT-library.html"
    paths = [
        line.removeprefix(f"file:{docs}")
        for line in manifest.read_text(encoding="utf-8").splitlines()
        if line == f"file:{docs}{copyright_file}" or line.startswith(f"file:{docs}licenses/")
    ]
    if copyright_file not in paths or len(paths) < 2 or len(paths) != len(set(paths)):
        raise LicenseError("the active rustc component lacks the standard-library notice set")
    notices = {}
    for path in sorted(paths):
        file = sysroot / docs / relative_path(path)
        if file.resolve() != file or not file.is_file() or not (contents := file.read_bytes()).strip():
            raise LicenseError(f"the active rustc component is missing notice {path}")
        notices["rust/" + path] = contents
    return {"compiler": version, "host": host[1]}, notices


def release_notices(
    root: Path, *, architecture: str, archive: str, digest: str, binary: bytes, source_commit: str
) -> list[tuple[str, bytes]]:
    """Build the companion archive's member bytes before publishing anything."""
    lock = (root / "rust/azazel-edge-core/Cargo.lock").read_bytes()
    project = (root / "LICENSE").read_bytes()
    if not project.strip():
        raise LicenseError("Edge's project LICENSE is empty")
    cargo = _cargo_registry()
    records = []
    files = {"LICENSE": project, "Cargo.lock": lock}
    for package in _registry_inputs(lock):
        record, notices = _crate_notices(cargo, package)
        records.append(record)
        files.update(notices)
    toolchain, original_texts = _standard_library_notices(root, binary)
    files.update(original_texts)
    index = {
        "schema": "azazel-edge-core/release-notices/v1",
        "architecture": architecture,
        "source_commit": source_commit,
        "build": "cargo build --offline --locked --release (fresh snapshot, verified private registry)",
        "artifact": archive,
        "artifact_sha256": digest,
        "scope": "Edge project, Cargo.lock registry inputs and Rust standard library",
        "rust": toolchain,
        "cargo_lock_sha256": sha256(lock),
        "crates": records,
        "files": {path: sha256(data) for path, data in sorted(files.items())},
    }
    files["NOTICE.json"] = (json.dumps(index, indent=2, sort_keys=True) + "\n").encode()
    return list(files.items())
