"""Verify the exact Stardos v1.000 font and original OFL delivery pair."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
FONT = "StardosStencilBold-9mzn.ttf"
PAGES_FONT = "StardosStencilBold.ttf"
NOTICE = "StardosStencil-OFL.txt"
FONT_SHA256 = "77d4b32606cddd6b52ec5769812652604270e6b70173aa57600920e18cb9fd11"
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


def verify_pages_artifact(archive):
    with tarfile.open(archive) as tar:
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

        verify_pair(read_bytes, PAGES_FONT)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"Usage: {sys.argv[0]} PATH_TO_PAGES_ARTIFACT_TAR")
    verify_pages_artifact(sys.argv[1])
    print("Pages artifact contains the exact Stardos v1.000 font and original OFL")
