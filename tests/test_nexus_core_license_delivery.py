"""The normal packaging command must publish matching notices for either CPU."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from test_nexus_core_package_v1 import EM, elf_header, fake_tree, packager

import nexus_core_acquire as acquisition


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def release_inputs(tmp_path, monkeypatch):
    root = tmp_path / "checkout"
    cache = tmp_path / "cargo" / "registry/cache/index.crates.io-test"
    cache.mkdir(parents=True)
    crate = cache / "example-1.0.0.crate"
    with tarfile.open(crate, "w:gz") as source:
        for name, data in {
            "Cargo.toml": b'[package]\nname = "example"\nversion = "1.0.0"\nlicense = "MIT"\n',
            "LICENSE": b"Original crate license",
        }.items():
            entry = tarfile.TarInfo(f"example-1.0.0/{name}")
            entry.size = len(data)
            source.addfile(entry, io.BytesIO(data))
    monkeypatch.setenv("CARGO_HOME", str(tmp_path / "cargo"))
    monkeypatch.setattr(packager, "_binary_reports_bytes", lambda *args, **kwargs: None)
    docs = tmp_path / "toolchain/share/doc/rust"
    (docs / "licenses").mkdir(parents=True)
    (docs / "COPYRIGHT-library.html").write_text("Original Rust copyright")
    (docs / "licenses/MIT.txt").write_text("Original Rust license")
    rustlib = tmp_path / "toolchain/lib/rustlib"
    rustlib.mkdir(parents=True)
    (rustlib / "manifest-rustc-x86_64-unknown-linux-gnu").write_text(
        "file:share/doc/rust/COPYRIGHT-library.html\nfile:share/doc/rust/licenses/MIT.txt\n"
    )
    compiler_version = "1.100.1 (example)"
    monkeypatch.setattr(
        "nexus_core_licenses.subprocess.check_output",
        lambda args, **kwargs: (
            f"rustc {compiler_version}\nhost: x86_64-unknown-linux-gnu\n"
            if "--version" in args else str(tmp_path / "toolchain")
        ),
    )

    def create_checkout(architecture):
        binary = elf_header(machine=EM[architecture]) + f"rustc version {compiler_version}\0".encode()
        fake_tree(root, binary)
        (root / "LICENSE").write_text("Original Edge license")
        lock = root / "rust/azazel-edge-core/Cargo.lock"
        lock.write_text(
            'version = 4\n[[package]]\nname = "example"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            f'checksum = "{_sha256(crate.read_bytes())}"\n'
        )
        return root

    def fresh_checkout(root, snapshot):
        import shutil

        shutil.copytree(root, snapshot)
        return "1" * 40

    monkeypatch.setattr(packager, "_fresh_release_checkout", fresh_checkout)
    return create_checkout, crate


@pytest.mark.parametrize("architecture", ["aarch64", "x86_64"])
def test_cli_companion_binds_original_texts_and_exact_payload(release_inputs, tmp_path, architecture):
    checkout, _ = release_inputs
    root = checkout(architecture)
    name = f"azazel-edge-core-0.1.0-{architecture}"
    outputs = []
    for run in ("first", "repeat"):
        out = tmp_path / run
        assert packager.main(["--root", str(root), "--release-out", str(out), "--architecture", architecture]) == 0
        outputs.append(out)
    out, repeated = outputs
    release = f"{name}.release.tar.gz"
    assert {p.name for p in out.iterdir()} == {release}
    assert (repeated / release).read_bytes() == (out / release).read_bytes()
    wrapper = out / release
    digest = _sha256(wrapper.read_bytes())
    acquired = tmp_path / "acquired"
    slot = acquisition.acquire(wrapper, digest, acquired)
    assert {p.name for p in slot.iterdir()} == {f"{name}.manifest.json", f"{name}.tar.gz"}
    assert (acquired / f"{name}.SHA256SUMS").is_file()
    with pytest.raises(FileExistsError):
        acquisition.acquire(wrapper, digest, acquired)
    with pytest.raises(ValueError, match="trusted digest"):
        acquisition.acquire(wrapper, "0" * 64, tmp_path / "failed")
    assert not (tmp_path / "failed").exists()

    with tarfile.open(slot / f"{name}.tar.gz") as package:
        assert set(package.getnames()) == {"config/redirect_policy.yaml", "bin/azazel-edge-core"}
    with tarfile.open(acquired / f"{name}.licenses.tar.gz") as notices:
        index = json.load(notices.extractfile("NOTICE.json"))
        assert index["architecture"] == architecture
        assert index["source_commit"] == "1" * 40
        assert index["artifact_sha256"] == _sha256((slot / f"{name}.tar.gz").read_bytes())
        assert notices.extractfile("LICENSE").read() == b"Original Edge license"
        assert notices.extractfile("crates/example-1.0.0/LICENSE").read() == b"Original crate license"
        assert notices.extractfile("rust/licenses/MIT.txt").read() == b"Original Rust license"
        assert set(index["files"]) == set(notices.getnames()) - {"NOTICE.json"}
        for filename, expected in index["files"].items():
            assert _sha256(notices.extractfile(filename).read()) == expected

    legacy = tmp_path / "legacy"
    assert packager.main(["--root", str(root), "--out", str(legacy), "--architecture", architecture]) == 0
    assert {p.name for p in legacy.iterdir()} == {
        f"{name}.manifest.json", f"{name}.manifest.json.sha256", f"{name}.tar.gz",
    }
    assert (legacy / f"{name}.tar.gz").read_bytes() == (slot / f"{name}.tar.gz").read_bytes()


def test_cli_refuses_before_publishing_if_a_locked_crate_was_replaced(release_inputs, tmp_path, capsys):
    checkout, crate = release_inputs
    root = checkout("x86_64")
    crate.write_bytes(b"tampered")
    out = tmp_path / "release"
    assert packager.main(["--root", str(root), "--release-out", str(out), "--architecture", "x86_64"]) == 2
    assert "matches Cargo.lock" in capsys.readouterr().err
    assert not out.exists()



def test_cli_refuses_if_rustc_component_notice_is_missing(release_inputs, tmp_path, capsys):
    checkout, _ = release_inputs
    root = checkout("x86_64")
    (tmp_path / "toolchain/share/doc/rust/licenses/MIT.txt").unlink()
    out = tmp_path / "release"
    assert packager.main(["--root", str(root), "--release-out", str(out), "--architecture", "x86_64"]) == 2
    assert "missing notice licenses/MIT.txt" in capsys.readouterr().err
    assert not out.exists()



@pytest.mark.parametrize("kind", ["duplicate", "traversal", "symlink"])
def test_acquisition_rejects_invalid_archive_members(tmp_path, kind):
    stem = "azazel-edge-core-0.1.0-x86_64"
    release = tmp_path / f"{stem}.release.tar.gz"
    with tarfile.open(release, "w:gz") as source:
        if kind == "duplicate":
            entries = [tarfile.TarInfo(f"{stem}.tar.gz")] * 2
        elif kind == "traversal":
            entries = [tarfile.TarInfo("../escaped")]
        else:
            entry = tarfile.TarInfo(f"{stem}.tar.gz")
            entry.type = tarfile.SYMTYPE
            entry.linkname = "../escaped"
            entries = [entry]
        for entry in entries:
            entry.size = 1 if entry.isfile() else 0
            source.addfile(entry, io.BytesIO(b"a"))
    output = tmp_path / "acquired"
    with pytest.raises(ValueError, match="release member"):
        acquisition.acquire(release, _sha256(release.read_bytes()), output)
    assert not output.exists()


@pytest.mark.parametrize("unsafe_name", ["example-1.0.0/LICENSE", "example-1.0.0/../outside"])
def test_lock_matching_archive_cannot_duplicate_or_escape_license_path(
    release_inputs, tmp_path, capsys, unsafe_name
):
    checkout, crate = release_inputs
    root = checkout("x86_64")
    original = _sha256(crate.read_bytes())
    with tarfile.open(crate) as source:
        members = [(item, source.extractfile(item).read()) for item in source]
    with tarfile.open(crate, "w:gz") as source:
        for item, data in members:
            source.addfile(item, io.BytesIO(data))
        extra = tarfile.TarInfo(unsafe_name)
        extra.size = 1
        source.addfile(extra, io.BytesIO(b"x"))
    lock = root / "rust/azazel-edge-core/Cargo.lock"
    lock.write_text(lock.read_text().replace(original, _sha256(crate.read_bytes())))
    out = tmp_path / "release"
    assert packager.main(["--root", str(root), "--release-out", str(out), "--architecture", "x86_64"]) == 2
    expected = "noncanonical license or source path" if ".." in unsafe_name else "archive member"
    assert expected in capsys.readouterr().err
    assert not out.exists()


def test_rustc_notice_symlink_refuses_without_replacing_previous_release(
    release_inputs, tmp_path, capsys
):
    checkout, _ = release_inputs
    root = checkout("x86_64")
    out = tmp_path / "release"
    args = ["--root", str(root), "--release-out", str(out), "--architecture", "x86_64"]
    assert packager.main(args) == 0
    wrapper = next(out.iterdir())
    original = wrapper.read_bytes()
    outside = tmp_path / "elsewhere"
    outside.write_text("not in rustc component")
    notice = tmp_path / "toolchain/share/doc/rust/licenses/MIT.txt"
    notice.unlink()
    notice.symlink_to(outside)
    assert packager.main(args) == 2
    assert "missing notice" in capsys.readouterr().err
    assert wrapper.read_bytes() == original


def test_release_refuses_to_mix_with_legacy_output(release_inputs, tmp_path, capsys):
    checkout, _ = release_inputs
    root = checkout("x86_64")
    out = tmp_path / "mixed"
    args = ["--root", str(root), "--architecture", "x86_64"]
    assert packager.main([*args, "--out", str(out)]) == 0
    assert packager.main([*args, "--release-out", str(out)]) == 2
    assert "separate output directory" in capsys.readouterr().err
    assert len(list(out.iterdir())) == 3


def test_private_cargo_input_ignores_prepopulated_source_cache(release_inputs, tmp_path):
    checkout, _ = release_inputs
    root = checkout("x86_64")
    poisoned = tmp_path / "cargo/registry/src/index.crates.io-test/example-1.0.0"
    poisoned.mkdir(parents=True)
    (poisoned / "LICENSE").write_text("untrusted replacement")
    vendor = tmp_path / "vendor"
    packager.stage_locked_registry(root, vendor)
    staged = vendor / "example-1.0.0"
    assert (staged / "LICENSE").read_bytes() == b"Original crate license"
    checksums = json.loads((staged / ".cargo-checksum.json").read_text())
    assert checksums["files"]["LICENSE"] == _sha256(b"Original crate license")


def test_acquisition_cleanup_retry_and_preserve_existing_destination(
    release_inputs, tmp_path, monkeypatch
):
    checkout, _ = release_inputs
    root = checkout("x86_64")
    out = tmp_path / "release"
    assert packager.main(["--root", str(root), "--release-out", str(out), "--architecture", "x86_64"]) == 0
    release = next(out.iterdir())
    digest = _sha256(release.read_bytes())
    destination = tmp_path / "received"
    write = acquisition._write_file

    def fail_companion(path, data):
        if path.name.endswith(".licenses.tar.gz"):
            raise OSError("injected disk failure before companion publication")
        write(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(acquisition, "_write_file", fail_companion)
        with pytest.raises(OSError, match="injected disk failure"):
            acquisition.acquire(release, digest, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(".azazel-edge-acquisition-*"))

    destination.mkdir()  # Even an empty preexisting destination must be kept.
    inode = destination.stat().st_ino
    with pytest.raises(FileExistsError):
        acquisition.acquire(release, digest, destination)
    assert destination.stat().st_ino == inode
    assert not list(destination.iterdir())
    assert not list(tmp_path.glob(".azazel-edge-acquisition-*"))
    destination.rmdir()

    slot = acquisition.acquire(release, digest, destination)
    assert slot.is_dir()
    assert len(list(slot.iterdir())) == 2
    assert len(list(destination.glob("*.licenses.tar.gz"))) == 1


@pytest.mark.parametrize("difference", ["source", "gateway", "payload"])
def test_conflicting_release_refused_and_identical_retry_keeps_inode(
    release_inputs, tmp_path, monkeypatch, difference
):
    checkout, _ = release_inputs
    root = checkout("x86_64")
    published = packager.build_release(root, tmp_path / "release", architecture="x86_64")
    original = published.read_bytes()
    inode = published.stat().st_ino
    with monkeypatch.context() as patch:
        fresh_checkout = packager._fresh_release_checkout

        def conflicting_checkout(root, snapshot):
            commit = fresh_checkout(root, snapshot)
            if difference == "payload":
                binary = snapshot / "rust/azazel-edge-core/target/release/azazel-edge-core"
                with binary.open("ab") as output:
                    output.write(b"changed payload")
            return "2" * 40 if difference == "source" else commit

        patch.setattr(packager, "_fresh_release_checkout", conflicting_checkout)
        other = packager.build_release(
            root, tmp_path / "other", architecture="x86_64", gateway=difference == "gateway"
        )
        with pytest.raises(ValueError, match="trusted digest"):
            acquisition.acquire(other, _sha256(original), tmp_path / "wrong-acquisition")
        with pytest.raises(packager.BuildRefused, match="conflicting release candidate"):
            packager.build_release(
                root, published.parent, architecture="x86_64", gateway=difference == "gateway"
            )

    assert packager.build_release(root, published.parent, architecture="x86_64") == published
    assert published.read_bytes() == original
    assert published.stat().st_ino == inode
    assert list(published.parent.iterdir()) == [published]
    assert acquisition.acquire(published, _sha256(original), tmp_path / "original-acquisition").is_dir()


@pytest.mark.parametrize("conflict", [False, True])
def test_concurrent_release_is_first_writer_wins(release_inputs, tmp_path, monkeypatch, conflict):
    checkout, _ = release_inputs
    root = checkout("x86_64")
    out = tmp_path / "release"
    originals = {
        gateway: packager.build_release(
            root, tmp_path / str(gateway), architecture="x86_64", gateway=gateway
        ).read_bytes()
        for gateway in (False, True)
    }
    ready = Barrier(2)
    link = packager.os.link

    def simultaneous_link(source, destination):
        ready.wait(timeout=15)
        link(source, destination)

    def publish(gateway):
        try:
            return packager.build_release(root, out, architecture="x86_64", gateway=gateway)
        except packager.BuildRefused as exc:
            assert "conflicting release candidate" in str(exc)
            return None

    with monkeypatch.context() as patch:
        patch.setattr(packager.os, "link", simultaneous_link)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(publish, (False, conflict)))

    published, = out.iterdir()
    assert results.count(published) == (1 if conflict else 2)
    assert published.read_bytes() == originals[results.index(published) == 1 and conflict]


def test_release_can_retry_after_publication_failure(release_inputs, tmp_path, monkeypatch):
    checkout, _ = release_inputs
    root = checkout("x86_64")
    out = tmp_path / "release"

    def interrupted_link(*args):
        raise OSError("publication interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(packager.os, "link", interrupted_link)
        with pytest.raises(OSError, match="publication interrupted"):
            packager.build_release(root, out, architecture="x86_64")
    assert not list(out.iterdir())
    assert packager.build_release(root, out, architecture="x86_64").is_file()


@pytest.mark.parametrize("config_name", ["config", "config.toml"])
@pytest.mark.parametrize("symlink", [False, True])
def test_release_refuses_ambient_cargo_configuration(tmp_path, config_name, symlink):
    parent = tmp_path / "parent"
    config = parent / ".cargo" / config_name
    config.parent.mkdir(parents=True)
    config.write_text('[build]\nrustc = "/should-never-run"\n')
    scratch = parent / "azazel-edge-release"
    snapshot = scratch / "source"
    snapshot.mkdir(parents=True)
    if symlink:
        relocated = tmp_path / "relocated"
        relocated.symlink_to(scratch, target_is_directory=True)
        snapshot = relocated / "source"
    with pytest.raises(packager.BuildRefused, match="release Cargo configuration is not allowed"):
        packager._refuse_cargo_configuration(snapshot)
