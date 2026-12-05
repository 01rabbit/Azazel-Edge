# Release Verification Guide

This guide documents lightweight release verification practices for Azazel-Edge.

## Verify checksums

When CI publishes `release-checksums.sha256`, verify local files with:

```bash
sha256sum -c release-checksums.sha256
```

At minimum, verify:
- `installer/internal/install_all.sh`
- `installer/internal/install_migrated_tools.sh`
- `installer/internal/install_ai_runtime.sh`

## Verify Stardos Stencil delivery

The standalone installer copies `StardosStencilBold-9mzn.ttf` and
`StardosStencil-OFL.txt` from the source `fonts/` directory to
`/opt/azazel-edge/fonts/`. The Pages site publishes the same pair at
`/Azazel-Edge/fonts/StardosStencilBold.ttf` and
`/Azazel-Edge/fonts/StardosStencil-OFL.txt`, with the site assets sourced from
`main:/docs`. The separate Nexus Core payload has no Stardos font.

After the merged commit publishes, download the deployment's `github-pages`
artifact using its exact Pages workflow run ID. The Pages font delivery workflow
checks the same archive on successful deployments.

```bash
gh run download "$pages_run_id" -n github-pages -D "$artifact_dir"
python3 tests/test_stardos_delivery.py "$artifact_dir/artifact.tar"
```

Record the merge commit, Pages run and artifact ID, and the SHA-256 values of
the installed and published pair. The regression tests execute the installer
asset steps in a temporary directory. CI scans the source and Pages candidate
archives for the retired ICBM filename and its exact bytes, including renamed
copies. The EPD renderer and web preview use Stardos for all states. Upgrades
use the Stardos pair regardless of whether a prior installation still has a
local ICBM file. Historical release archives remain separate from this
verification.

## Verify SBOM and dependency scan artifacts

CI uploads:
- `sbom-runtime.cdx.json` (CycloneDX)
- `pip-audit-runtime.json` (dependency vulnerability baseline)

Review both artifacts before promoting a release to field deployment.

## Recommended maintainer practices

- Use signed tags for release points.
- Keep release notes linked to merged PRs and issue IDs.
- Keep `docs/CHANGELOG.md` updated per release.
- Keep `docs/API_REFERENCE.md` and `docs/CONFIGURATION.md` aligned with the released API/configuration surface.

## Documentation sync checks (release gate)

Before release cut, confirm:
- If API routes/contract changed since previous release, `docs/API_REFERENCE.md` was reviewed and updated.
- If environment variables, policy paths, or runtime toggles changed since previous release, `docs/CONFIGURATION.md` was reviewed and updated.

## Scope note

This project currently uses a practical baseline and is not claiming full SLSA or enterprise signing compliance.

## BHUSA 2026 booth freeze note

For the Black Hat USA 2026 booth demo, use the dedicated freeze and command
documents rather than this generic guide alone:

- `docs/arsenal/bhusa-2026-freeze-candidate.md`
- `docs/arsenal/bhusa-2026-final-command-sheet.md`
- `bin/azazel-edge-bhusa-verify`
- `bin/azazel-edge-bhusa-freeze-check`

## Optional integration smoke checks

Sensor installer and unit verification:

```bash
bash -n installer/internal/install_sensors.sh
systemd-analyze verify systemd/azazel-edge-snmp-poller.service
systemd-analyze verify systemd/azazel-edge-netflow-receiver.service
```

When `ENABLE_VECTOR=1` is used during installation:

```bash
systemctl is-active azazel-edge-vector
vector --version
test -f /etc/azazel-edge/vector/vector.toml
```

When Wazuh Agent is installed via `installer/internal/install_wazuh_agent.sh`:

```bash
systemctl is-active wazuh-agent
test ! -e /var/ossec/active-response/bin/azazel-block.sh
python3 -c "import sys, xml.etree.ElementTree as ET; b = list(ET.parse('/var/ossec/etc/ossec.conf').getroot().iter('active-response')); sys.exit(0 if b and all((e.findtext('disabled') or '').strip() == 'yes' for e in b) else 1)"
grep -q "/etc/azazel-edge/vector" /var/ossec/etc/ossec.conf
```
