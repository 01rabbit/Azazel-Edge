"""Verify the exact Stardos v1.000 font and original OFL delivery pair."""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
FONT = "StardosStencilBold-9mzn.ttf"
PAGES_FONT = "StardosStencilBold.ttf"
NOTICE = "StardosStencil-OFL.txt"
FONT_SHA256 = "77d4b32606cddd6b52ec5769812652604270e6b70173aa57600920e18cb9fd11"
RETIRED_NAME = "icbmss20.ttf"
RETIRED_SIZE = 16684
RETIRED_SHA256 = "8e73f126b732e668173131d0da0fe337012521caba58b931ccdf863b1abb9fe6"
NOTICE_SHA256 = "88d3abd47414e7912d0d2eb44ca89e0b1bd7c43cc2ebe58a8a75281ad75a0f60"


def verify_pair(read_bytes, font):
    for name, expected in ((font, FONT_SHA256), (NOTICE, NOTICE_SHA256)):
        actual = hashlib.sha256(read_bytes(name)).hexdigest()
        if actual != expected:
            raise ValueError(f"{name}: SHA-256 {actual}, expected {expected}")


def test_stardos_source_and_pages_pairs():
    verify_pair(lambda name: (ROOT / "fonts" / name).read_bytes(), FONT)
    verify_pair(lambda name: (ROOT / "docs/fonts" / name).read_bytes(), PAGES_FONT)


def test_stardos_standalone_installer_pair(tmp_path):
    installer = (ROOT / "installer/internal/install_migrated_tools.sh").read_text()
    # Run the installer's own directory and asset stages in a temporary root.
    directories = installer.split('echo "[2/16] Create base directories"\n', 1)[1]
    directories = directories.split('echo "[3/16]', 1)[0]
    assets = installer.split('echo "[7/16] Install assets"\n', 1)[1]
    assets = assets.split('echo "[7.5/16]', 1)[0]
    stages = (directories + assets).replace("/opt/azazel-edge", '"$STAGING_ROOT"')
    subprocess.run(
        ["bash", "-eu", "-c", stages],
        env={**os.environ, "REPO_ROOT": str(ROOT), "STAGING_ROOT": str(tmp_path)},
        check=True,
    )
    verify_pair(lambda name: (tmp_path / "fonts" / name).read_bytes(), FONT)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            reject_retired_font(path.name, path.stat().st_size, path.read_bytes)


def reject_retired_font(name, size, read_bytes):
    if Path(name).name.casefold() == RETIRED_NAME or (
        size == RETIRED_SIZE and hashlib.sha256(read_bytes()).hexdigest() == RETIRED_SHA256
    ):
        raise ValueError(f"Retired ICBM font in delivery: {name}")


def verify_font_archive(archive, source_archive=False):
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            if member.isfile():
                reject_retired_font(
                    member.name, member.size, lambda: tar.extractfile(member).read()
                )

        def read_bytes(name):
            member_path = f"fonts/{name}"
            matches = [
                member for member in tar.getmembers()
                if member.name.removeprefix("./") == member_path
            ]
            if len(matches) != 1 or not matches[0].isfile():
                raise ValueError(f"Expected one regular archive member at {member_path}")
            with tar.extractfile(matches[0]) as entry:
                return entry.read()

        verify_pair(read_bytes, FONT if source_archive else PAGES_FONT)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--source-archive", action="store_true", help="verify a Git source tar")
    args = parser.parse_args()
    verify_font_archive(args.archive, args.source_archive)
    print("Archive contains the exact Stardos v1.000 font and original OFL and excludes ICBM")
