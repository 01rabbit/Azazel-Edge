#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENABLE_SERVICES="${ENABLE_SERVICES:-1}"
ENABLE_NTFY="${ENABLE_NTFY:-1}"
ENABLE_HTTPS="${ENABLE_HTTPS:-1}"
ENABLE_LOCAL_CA="${ENABLE_LOCAL_CA:-1}"
ENABLE_SECURITY_STACK="${ENABLE_SECURITY_STACK:-1}"
ENABLE_RUST_CORE="${ENABLE_RUST_CORE:-1}"
SKIP_LUKS="${SKIP_LUKS:-0}"
VENV_DIR="/opt/azazel-edge/venv"

case "$ENABLE_RUST_CORE" in
  0|1) ;;
  *) echo "ENABLE_RUST_CORE must be 0 or 1 (got: $ENABLE_RUST_CORE)" >&2; exit 1 ;;
esac

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo $0"
  exit 1
fi

# Edge#206: the security stack sets up the encrypted secrets volume by default
# and its passphrase is typed on a terminal. Checked before anything is
# installed, so an unattended run stops here with an error instead of
# failing (or waiting) at step 16. Only SKIP_LUKS=1 skips the volume.
# stdin only: see require_tty in install_encrypted_storage.sh (cryptsetup
# prompts only when stdin is a terminal).
if [[ "$ENABLE_SECURITY_STACK" == "1" && "$SKIP_LUKS" != "1" && ! -e /dev/mapper/azazel-secrets ]] \
    && [[ ! -t 0 ]]; then
  echo "ERROR: the encrypted secrets volume (Edge#206, on by default) needs a passphrase typed on a terminal, and stdin is not one. Run the installer from an interactive terminal (to keep a log, use: script -c 'sudo ...' install.log, or pipe only the output: 2>&1 | tee install.log), or, to install without encrypted storage, re-run it with SKIP_LUKS=1 set explicitly." >&2
  exit 1
fi

# Raspberry Pi OS (raspi-config and the firmware config.txt present): the
# EPD needs SPI and the Pi 5 GPIO stack from the Raspberry Pi repository.
is_raspberry_pi_os() {
  command -v raspi-config >/dev/null 2>&1 && [[ -f /boot/firmware/config.txt ]]
}

# True when the apt sources offer the package (the Raspberry Pi repository
# offers python3-lgpio; plain Debian, e.g. a VM, does not). The output is
# taken into a variable first: piped into `grep -q`, apt-cache is killed by
# SIGPIPE when grep exits at the first match, and pipefail turns every match
# into a failure.
apt_has_package() {
  local policy
  policy="$(apt-cache policy "$1" 2>/dev/null)" || return 1
  grep -Eq '^[[:space:]]+Candidate: [^(]' <<<"$policy"
}

echo "[1/16] Install OS dependencies"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  python3 python3-venv python3-pip \
  network-manager iw curl dnsmasq nginx openssl \
  python3-dev python3-numpy python3-pil python3-spidev \
  fonts-noto-cjk git

# EPD GPIO (Waveshare epdconfig imports spidev and gpiozero). The Pi 5 GPIO
# sits behind the RP1, which only lgpio drives: python3-rpi.gpio does not
# work there, and installing it removes python3-rpi-lgpio (its Pi 5
# replacement, which Provides and Conflicts with it). Only the Raspberry Pi
# repository has python3-lgpio and the gpiozero that uses it; without it
# (plain Debian, e.g. a VM) no GPIO stack is installed and the EPD has no
# hardware output.
EPD_GPIO_STACK=0
if apt_has_package python3-lgpio; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y \
    python3-lgpio python3-rpi-lgpio python3-gpiozero
  EPD_GPIO_STACK=1
else
  echo "NOTICE: python3-lgpio is not in the apt sources (no Raspberry Pi repository); the EPD GPIO libraries are not installed and the e-Paper display has no hardware output on this host."
fi

if is_raspberry_pi_os; then
  echo "[1/16] Enable SPI for the EPD (Raspberry Pi OS)"
  raspi-config nonint do_spi 0
  if [[ ! -e /dev/spidev0.0 ]]; then
    echo "NOTICE: SPI is enabled in /boot/firmware/config.txt but /dev/spidev0.0 is not there yet; reboot before the EPD can draw."
  fi
fi

if [[ "$ENABLE_RUST_CORE" == "1" ]]; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y rustc cargo
fi

if [[ ! -d /opt/waveshare-epd ]]; then
  echo "[1/16] Clone Waveshare e-Paper repository"
  git clone https://github.com/waveshare/e-Paper /opt/waveshare-epd
fi

echo "[2/16] Create base directories"
install -d \
  /opt/azazel-edge/py/azazel_edge \
  /opt/azazel-edge/py/azazel_edge/arbiter \
  /opt/azazel-edge/py/azazel_edge/audit \
  /opt/azazel-edge/py/azazel_edge/correlation \
  /opt/azazel-edge/py/azazel_edge/evaluators \
  /opt/azazel-edge/py/azazel_edge/evidence_plane \
  /opt/azazel-edge/py/azazel_edge/explanations \
  /opt/azazel-edge/py/azazel_edge/impact \
  /opt/azazel-edge/py/azazel_edge/integrations \
  /opt/azazel-edge/py/azazel_edge/knowledge \
  /opt/azazel-edge/py/azazel_edge/notify \
  /opt/azazel-edge/py/azazel_edge/tactics_engine \
  /opt/azazel-edge/py/azazel_edge/sensors \
  /opt/azazel-edge/py/azazel_edge/sigma \
  /opt/azazel-edge/py/azazel_edge/sot \
  /opt/azazel-edge/py/azazel_edge/triage \
  /opt/azazel-edge/py/azazel_edge/triage/flows \
  /opt/azazel-edge/py/azazel_edge/ti \
  /opt/azazel-edge/py/azazel_edge/yara \
  /opt/azazel-edge/py/azazel_edge_control/scripts \
  /opt/azazel-edge/py/azazel_edge_ai \
  /opt/azazel-edge/azazel_edge_web/static \
  /opt/azazel-edge/azazel_edge_web/templates \
  /opt/azazel-edge/runbooks/noc \
  /opt/azazel-edge/runbooks/ops \
  /opt/azazel-edge/runbooks/soc \
  /opt/azazel-edge/runbooks/user \
  /opt/azazel-edge/security/opencanary \
  /opt/azazel-edge/security/suricata \
  /opt/azazel-edge/fonts \
  /opt/azazel-edge/images \
  /opt/azazel-edge/icons/epd \
  /opt/azazel-edge/logs/tactics_engine

echo "[3/16] Install azazel_edge core modules"
install -m 0644 "$REPO_ROOT/py/azazel_edge/__init__.py" /opt/azazel-edge/py/azazel_edge/__init__.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/path_schema.py" /opt/azazel-edge/py/azazel_edge/path_schema.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/control_plane.py" /opt/azazel-edge/py/azazel_edge/control_plane.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/peercred.py" /opt/azazel-edge/py/azazel_edge/peercred.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/cli_unified.py" /opt/azazel-edge/py/azazel_edge/cli_unified.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/cli_unified_textual.py" /opt/azazel-edge/py/azazel_edge/cli_unified_textual.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/ai_governance.py" /opt/azazel-edge/py/azazel_edge/ai_governance.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/config_drift.py" /opt/azazel-edge/py/azazel_edge/config_drift.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/scenario_replay.py" /opt/azazel-edge/py/azazel_edge/scenario_replay.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/dummy_eve.py" /opt/azazel-edge/py/azazel_edge/dummy_eve.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/opencanary_redirect.py" /opt/azazel-edge/py/azazel_edge/opencanary_redirect.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/runbooks.py" /opt/azazel-edge/py/azazel_edge/runbooks.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/runbook_review.py" /opt/azazel-edge/py/azazel_edge/runbook_review.py
# Imported by the installed modules above or started by an installed launcher
# (Edge#477; tests/test_installer_module_coverage_477_v1.py keeps this list
# complete).
install -m 0644 "$REPO_ROOT/py/azazel_edge/_util.py" /opt/azazel-edge/py/azazel_edge/_util.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/aggregator.py" /opt/azazel-edge/py/azazel_edge/aggregator.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/audit_review.py" /opt/azazel-edge/py/azazel_edge/audit_review.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/deception_effectiveness_client.py" /opt/azazel-edge/py/azazel_edge/deception_effectiveness_client.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/deception_shadow.py" /opt/azazel-edge/py/azazel_edge/deception_shadow.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/decision_layers.py" /opt/azazel-edge/py/azazel_edge/decision_layers.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/fabric_view.py" /opt/azazel-edge/py/azazel_edge/fabric_view.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/i18n.py" /opt/azazel-edge/py/azazel_edge/i18n.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/policy.py" /opt/azazel-edge/py/azazel_edge/policy.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/snapshot_model.py" /opt/azazel-edge/py/azazel_edge/snapshot_model.py

for package in \
  arbiter \
  audit \
  correlation \
  evaluators \
  evidence_plane \
  explanations \
  impact \
  integrations \
  knowledge \
  notify \
  sensors \
  sigma \
  sot \
  triage \
  ti \
  yara
do
  install -m 0644 "$REPO_ROOT/py/azazel_edge/${package}/"*.py "/opt/azazel-edge/py/azazel_edge/${package}/"
done

echo "[4/16] Install tactics modules"
install -m 0644 "$REPO_ROOT/py/azazel_edge/tactics_engine/__init__.py" /opt/azazel-edge/py/azazel_edge/tactics_engine/__init__.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/tactics_engine/config_hash.py" /opt/azazel-edge/py/azazel_edge/tactics_engine/config_hash.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/tactics_engine/decision_logger.py" /opt/azazel-edge/py/azazel_edge/tactics_engine/decision_logger.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/tactics_engine/eve_parser.py" /opt/azazel-edge/py/azazel_edge/tactics_engine/eve_parser.py
install -m 0644 "$REPO_ROOT/py/azazel_edge/tactics_engine/scorer.py" /opt/azazel-edge/py/azazel_edge/tactics_engine/scorer.py

echo "[5/16] Install control-daemon modules"
install -m 0644 "$REPO_ROOT/py/azazel_edge_control/__init__.py" /opt/azazel-edge/py/azazel_edge_control/__init__.py
install -m 0644 "$REPO_ROOT/py/azazel_edge_control/daemon.py" /opt/azazel-edge/py/azazel_edge_control/daemon.py
install -m 0644 "$REPO_ROOT/py/azazel_edge_control/mode_manager.py" /opt/azazel-edge/py/azazel_edge_control/mode_manager.py
install -m 0644 "$REPO_ROOT/py/azazel_edge_control/wifi_scan.py" /opt/azazel-edge/py/azazel_edge_control/wifi_scan.py
install -m 0644 "$REPO_ROOT/py/azazel_edge_control/wifi_connect.py" /opt/azazel-edge/py/azazel_edge_control/wifi_connect.py
install -m 0755 "$REPO_ROOT/py/azazel_edge_control/scripts/"*.sh /opt/azazel-edge/py/azazel_edge_control/scripts/
install -m 0644 "$REPO_ROOT/py/azazel_edge_ai/__init__.py" /opt/azazel-edge/py/azazel_edge_ai/__init__.py
install -m 0644 "$REPO_ROOT/py/azazel_edge_ai/agent.py" /opt/azazel-edge/py/azazel_edge_ai/agent.py
install -m 0644 "$REPO_ROOT/py/azazel_edge_ai/mio_live_auxiliary.py" /opt/azazel-edge/py/azazel_edge_ai/mio_live_auxiliary.py
install -m 0644 "$REPO_ROOT/py/azazel_edge_ai/mio_model_lane.py" /opt/azazel-edge/py/azazel_edge_ai/mio_model_lane.py
install -m 0644 "$REPO_ROOT/py/azazel_edge_ai/mio_knowledge_lane.py" /opt/azazel-edge/py/azazel_edge_ai/mio_knowledge_lane.py
install -m 0644 "$REPO_ROOT/py/azazel_edge_runbook_broker.py" /opt/azazel-edge/py/azazel_edge_runbook_broker.py

echo "[6/16] Install WebUI and EPD modules"
install -m 0644 "$REPO_ROOT/azazel_edge_web/app.py" /opt/azazel-edge/azazel_edge_web/app.py
install -m 0644 "$REPO_ROOT/azazel_edge_web/knowledge_receipt.py" /opt/azazel-edge/azazel_edge_web/knowledge_receipt.py
install -m 0644 "$REPO_ROOT/azazel_edge_web/auth.py" /opt/azazel-edge/azazel_edge_web/auth.py
install -m 0644 "$REPO_ROOT/azazel_edge_web/io_helpers.py" /opt/azazel-edge/azazel_edge_web/io_helpers.py
install -m 0644 "$REPO_ROOT/azazel_edge_web/static/"*.css "$REPO_ROOT/azazel_edge_web/static/"*.js /opt/azazel-edge/azazel_edge_web/static/
install -m 0644 "$REPO_ROOT/azazel_edge_web/templates/"*.html /opt/azazel-edge/azazel_edge_web/templates/
install -m 0644 "$REPO_ROOT/py/azazel_edge_menu.py" /opt/azazel-edge/py/azazel_edge_menu.py
install -m 0644 "$REPO_ROOT/py/azazel_edge_status.py" /opt/azazel-edge/py/azazel_edge_status.py
install -m 0644 "$REPO_ROOT/py/azazel_edge_epd.py" /opt/azazel-edge/py/azazel_edge_epd.py
install -m 0644 "$REPO_ROOT/py/azazel_edge_epd_mode_refresh.py" /opt/azazel-edge/py/azazel_edge_epd_mode_refresh.py

echo "[7/16] Install assets"
install -m 0644 "$REPO_ROOT/fonts/StardosStencil-OFL.txt" /opt/azazel-edge/fonts/StardosStencil-OFL.txt
install -m 0644 "$REPO_ROOT/fonts/StardosStencilBold-9mzn.ttf" /opt/azazel-edge/fonts/StardosStencilBold-9mzn.ttf
install -m 0644 "$REPO_ROOT/fonts/icbmss20.ttf" /opt/azazel-edge/fonts/icbmss20.ttf
install -m 0644 "$REPO_ROOT/icons/epd/"*.png /opt/azazel-edge/icons/epd/
install -m 0644 "$REPO_ROOT/images/"* /opt/azazel-edge/images/

echo "[7.5/16] Install SOC policy and ATT&CK mapping"
# policy.py and knowledge/attack_mapping.py read <install root>/config/ (not
# the working directory, which is / under systemd). Root-owned and read-only
# for the services; the TI feeds and Sigma rules under config/ are not
# installed here (they change the SOC scores).
install -d -o root -g root -m 0755 /opt/azazel-edge/config
install -m 0644 -o root -g root "$REPO_ROOT/config/soc_policy.yaml" /opt/azazel-edge/config/soc_policy.yaml
install -m 0644 -o root -g root "$REPO_ROOT/config/attack_mapping.yaml" /opt/azazel-edge/config/attack_mapping.yaml

echo "[8/16] Build Python runtime (venv + pip)"
if [[ ! -d "$VENV_DIR" ]]; then
  python3 -m venv "$VENV_DIR"
fi
"$VENV_DIR/bin/python" -m pip install --upgrade pip wheel setuptools
"$VENV_DIR/bin/pip" install -r "$REPO_ROOT/requirements/runtime.txt"

# The EPD hardware modules come from apt (built for this Python and, on
# Raspberry Pi OS, for the Pi 5), but the venv does not see
# /usr/lib/python3/dist-packages. Only these modules (and their metadata,
# which gpiozero reads to find a pin factory named by GPIOZERO_PIN_FACTORY)
# are linked into a directory of the venv that a .pth file appends to
# sys.path. The rest of the system packages stay out of the venv (no
# --system-site-packages), so pip never takes a requirement in
# requirements/runtime.txt as satisfied by an apt package: those always come
# from the venv. Rebuilt on every run.
link_system_hw_modules() {
  local venv="$1" gpio="$2" sys_dir=/usr/lib/python3/dist-packages
  local hw_dir="$venv/azazel-system-hw" purelib name path found
  local -a names=(spidev)
  [[ "$gpio" == "1" ]] && names+=(gpiozero colorzero lgpio _lgpio)
  purelib="$("$venv/bin/python" -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
  rm -rf -- "${hw_dir:?}"
  install -d -m 0755 "$hw_dir"
  for name in "${names[@]}"; do
    found=0
    for path in "$sys_dir/$name" "$sys_dir/$name.py" "$sys_dir/$name".cpython-*.so "$sys_dir/$name".abi3.so; do
      [[ -e "$path" ]] || continue
      ln -s "$path" "$hw_dir/$(basename -- "$path")"
      found=1
    done
    for path in "$sys_dir/$name"-[0-9]*.egg-info "$sys_dir/$name"-[0-9]*.dist-info; do
      [[ -e "$path" ]] && ln -s "$path" "$hw_dir/$(basename -- "$path")"
    done
    if [[ "$found" != "1" ]]; then
      echo "ERROR: $name is not in $sys_dir (its apt package is missing)." >&2
      return 1
    fi
  done
  printf '%s\n' "$hw_dir" > "$purelib/azazel-system-hw.pth"
  if [[ "$gpio" == "1" ]]; then
    "$venv/bin/python" -c 'import spidev, gpiozero, lgpio, gpiozero.pins.lgpio'
  else
    "$venv/bin/python" -c 'import spidev'
  fi
}
link_system_hw_modules "$VENV_DIR" "$EPD_GPIO_STACK"

echo "[9/16] Install launchers"
install -m 0755 "$REPO_ROOT/bin/azazel-edge-path-schema" /usr/local/bin/azazel-edge-path-schema
install -m 0755 "$REPO_ROOT/bin/azazel-edge-tui" /usr/local/bin/azazel-edge-tui
install -m 0755 "$REPO_ROOT/bin/azazel-edge-web" /usr/local/bin/azazel-edge-web
install -m 0755 "$REPO_ROOT/bin/azazel-edge-compose" /usr/local/bin/azazel-edge-compose
install -m 0755 "$REPO_ROOT/bin/azazel-edge-epd" /usr/local/bin/azazel-edge-epd
install -m 0755 "$REPO_ROOT/bin/azazel-edge-epd-refresh" /usr/local/bin/azazel-edge-epd-refresh
install -m 0755 "$REPO_ROOT/bin/azazel-edge-control-daemon" /usr/local/bin/azazel-edge-control-daemon
install -m 0755 "$REPO_ROOT/bin/azazel-edge-ai-agent" /usr/local/bin/azazel-edge-ai-agent
install -m 0755 "$REPO_ROOT/bin/azazel-edge-runbook-broker" /usr/local/bin/azazel-edge-runbook-broker
install -m 0755 "$REPO_ROOT/bin/azazel-edge-scenario-replay" /usr/local/bin/azazel-edge-scenario-replay
install -m 0755 "$REPO_ROOT/bin/azazel-edge-dummy-eve" /usr/local/bin/azazel-edge-dummy-eve
install -m 0755 "$REPO_ROOT/bin/azazel-edge-injector" /usr/local/bin/azazel-edge-injector
install -m 0755 "$REPO_ROOT/bin/azazel-edge-audit-review" /usr/local/bin/azazel-edge-audit-review
install -m 0755 "$REPO_ROOT/installer/internal/set_dev_remote_access.sh" /opt/azazel-edge/set_dev_remote_access.sh
# install_ai_runtime.sh is not placed under /opt/azazel-edge: it finds the
# compose files and provisioning scripts it installs relative to its own
# location (REPO_ROOT two levels up), so a copy there resolves REPO_ROOT to
# "/" and cannot run. Run it from the repository checkout (install_all.sh
# does). A copy an earlier install left there is removed.
rm -f -- /opt/azazel-edge/install_ai_runtime.sh
install -m 0755 "$REPO_ROOT/installer/internal/provision_web_token.sh" /opt/azazel-edge/provision_web_token.sh
install -m 0755 "$REPO_ROOT/installer/internal/provision_trust_capsule_key.sh" /opt/azazel-edge/provision_trust_capsule_key.sh
install -m 0755 "$REPO_ROOT/installer/internal/setup_web_account.sh" /opt/azazel-edge/setup_web_account.sh
install -m 0755 "$REPO_ROOT/installer/internal/setup_agent_account.sh" /opt/azazel-edge/setup_agent_account.sh
install -m 0755 "$REPO_ROOT/installer/internal/provision_mattermost_workspace.sh" /opt/azazel-edge/provision_mattermost_workspace.sh
install -m 0755 "$REPO_ROOT/installer/internal/provision_mattermost_command.sh" /opt/azazel-edge/provision_mattermost_command.sh
install -m 0755 "$REPO_ROOT/installer/internal/verify_runtime_sync.sh" /opt/azazel-edge/verify_runtime_sync.sh
install -m 0755 "$REPO_ROOT/installer/internal/verify_runtime_sync.sh" /usr/local/bin/azazel-edge-runtime-sync-check

echo "[10/16] Install systemd units"
install -m 0644 "$REPO_ROOT/systemd/azazel-edge-control-daemon.service" /etc/systemd/system/azazel-edge-control-daemon.service
install -m 0644 "$REPO_ROOT/systemd/azazel-edge-web.service" /etc/systemd/system/azazel-edge-web.service
install -m 0644 "$REPO_ROOT/systemd/azazel-edge-epd-refresh.service" /etc/systemd/system/azazel-edge-epd-refresh.service
install -m 0644 "$REPO_ROOT/systemd/azazel-edge-epd-refresh.timer" /etc/systemd/system/azazel-edge-epd-refresh.timer
install -m 0644 "$REPO_ROOT/systemd/azazel-edge-opencanary.service" /etc/systemd/system/azazel-edge-opencanary.service
install -m 0644 "$REPO_ROOT/systemd/azazel-edge-suricata.service" /etc/systemd/system/azazel-edge-suricata.service
install -m 0644 "$REPO_ROOT/systemd/azazel-edge-ai-agent.service" /etc/systemd/system/azazel-edge-ai-agent.service
# The AI agent's group-shared directories (Edge#471 stage 2).
install -m 0644 "$REPO_ROOT/systemd/azazel-edge-agent.tmpfiles.conf" /etc/tmpfiles.d/azazel-edge-agent.conf
if [[ "$ENABLE_RUST_CORE" == "1" ]]; then
  install -m 0644 "$REPO_ROOT/systemd/azazel-edge-core.service" /etc/systemd/system/azazel-edge-core.service
fi
systemctl daemon-reload

echo "[11/16] Prepare runtime/config paths"
# /etc/azazel-edge holds secrets and the device inventory (sot.yaml): it is
# created 0750 and an existing one keeps its mode (`install -d` would reset it
# to 0755). setup_web_account.sh below gives the Web UI access to it.
[[ -d /etc/azazel-edge ]] || install -d -m 0750 /etc/azazel-edge
install -d /var/log/azazel-edge /run/azazel-edge
WEB_ENV="/etc/default/azazel-edge-web"
touch "$WEB_ENV"
if ! grep -q '^AZAZEL_WEB_TOKEN_FILE=' "$WEB_ENV"; then
  echo 'AZAZEL_WEB_TOKEN_FILE=/etc/azazel-edge/web_token.txt' >> "$WEB_ENV"
fi
if ! grep -q '^AZAZEL_AUTH_FAIL_OPEN=' "$WEB_ENV"; then
  echo 'AZAZEL_AUTH_FAIL_OPEN=0' >> "$WEB_ENV"
fi
/opt/azazel-edge/provision_web_token.sh
SECURITY_ENV="/etc/default/azazel-edge-security"
touch "$SECURITY_ENV"
# Edge#477: the key that signs the decision trust capsules (0600 root:root,
# read by the AI agent's unit). A key already there, or one set by hand in
# $SECURITY_ENV, is kept; the key is never printed.
/opt/azazel-edge/provision_trust_capsule_key.sh /etc/azazel-edge/trust-capsule.env "$SECURITY_ENV"
# Edge#471 stage 1: the shared runtime directory is 0750 with group
# azazel-control, so the Web UI (azazel-web, a member) can reach control.sock
# and read the runtime files but cannot create, rename or remove anything in
# it. setup_web_account.sh below moves the old defaults (0770, empty group).
if ! grep -q '^AZAZEL_RUNTIME_DIR_MODE=' "$SECURITY_ENV"; then
  echo 'AZAZEL_RUNTIME_DIR_MODE=0750' >> "$SECURITY_ENV"
fi
if ! grep -q '^AZAZEL_CONTROL_SOCKET_MODE=' "$SECURITY_ENV"; then
  echo 'AZAZEL_CONTROL_SOCKET_MODE=0660' >> "$SECURITY_ENV"
fi
# ai-bridge.sock is always owner only (0600) in its own 0700 directory
# (/run/azazel-edge-ai, created by the AI agent) and never takes the shared
# group below, so AZAZEL_AI_SOCKET_MODE is no longer seeded; an existing line
# is ignored by the agent (Edge#462). The shared group applies to the runtime
# directory and control.sock only. A line that still points the socket into
# the shared runtime directory (the old default) is moved to the new default:
# the agent refuses a socket directory that is not private.
for env_file in "$SECURITY_ENV" "$WEB_ENV"; do
  sed -i -E 's#^AZAZEL_AI_SOCKET=(["'"'"']?)/run/azazel-edge/ai-bridge\.sock(["'"'"']?)$#AZAZEL_AI_SOCKET=\1/run/azazel-edge-ai/ai-bridge.sock\2#' "$env_file"
done
if ! grep -q '^AZAZEL_RUNTIME_SOCKET_GROUP=' "$SECURITY_ENV"; then
  echo 'AZAZEL_RUNTIME_SOCKET_GROUP=azazel-control' >> "$SECURITY_ENV"
fi
# Edge#471 stage 1: the Web UI runs as azazel-web. Stop it (it may still run
# as root from the previous unit) before its state is copied, then create the
# accounts, move old defaults, copy its state and set the token modes.
if systemctl is-active --quiet azazel-edge-web.service 2>/dev/null; then
  systemctl stop azazel-edge-web.service
fi
/opt/azazel-edge/setup_web_account.sh
# Edge#471 stage 2: the AI agent runs as azazel-agent. Stop it (it may still
# run as root from the previous unit) before its logs, audit chain and P0
# queue move together into its own directory.
if systemctl is-active --quiet azazel-edge-ai-agent.service 2>/dev/null; then
  systemctl stop azazel-edge-ai-agent.service
fi
/opt/azazel-edge/setup_agent_account.sh
if [[ ! -f /run/azazel-edge/ui_snapshot.json ]]; then
  cat > /run/azazel-edge/ui_snapshot.json <<'EOD'
{"now_time":"","ssid":"-","user_state":"CHECKING","recommendation":"Initializing","evidence":[],"snapshot_epoch":0}
EOD
fi

echo "[11.5/16] Install runbook registry and AI compose assets"
install -m 0644 "$REPO_ROOT/security/docker-compose.ollama.yml" /opt/azazel-edge/security/docker-compose.ollama.yml
install -m 0644 "$REPO_ROOT/security/docker-compose.mattermost.yml" /opt/azazel-edge/security/docker-compose.mattermost.yml
install -m 0644 "$REPO_ROOT/security/.env" /opt/azazel-edge/security/.env
install -m 0644 "$REPO_ROOT/runbooks/noc/"*.yaml /opt/azazel-edge/runbooks/noc/
install -m 0644 "$REPO_ROOT/runbooks/ops/"*.yaml /opt/azazel-edge/runbooks/ops/
install -m 0644 "$REPO_ROOT/runbooks/soc/"*.yaml /opt/azazel-edge/runbooks/soc/
install -m 0644 "$REPO_ROOT/runbooks/user/"*.yaml /opt/azazel-edge/runbooks/user/
install -m 0644 "$REPO_ROOT/py/azazel_edge/triage/flows/"*.yaml /opt/azazel-edge/py/azazel_edge/triage/flows/
if [[ ! -e /etc/azazel-gadget ]]; then
  ln -s /etc/azazel-edge /etc/azazel-gadget
fi
if [[ ! -e /var/log/azazel-gadget ]]; then
  ln -s /var/log/azazel-edge /var/log/azazel-gadget
fi
if [[ ! -e /run/azazel-gadget ]]; then
  ln -s /run/azazel-edge /run/azazel-gadget
fi

echo "[11.8/16] Build and install the Rust defense core (ENABLE_RUST_CORE=$ENABLE_RUST_CORE)"
# Built and installed before any service is enabled: a unit enabled before
# its binary exists fails, hits its start limit and stays failed.
if [[ "$ENABLE_RUST_CORE" == "1" ]]; then
  install -d /opt/azazel-edge/rust/azazel-edge-core/src
  install -m 0644 "$REPO_ROOT/rust/azazel-edge-core/Cargo.toml" /opt/azazel-edge/rust/azazel-edge-core/Cargo.toml
  install -m 0644 "$REPO_ROOT/rust/azazel-edge-core/Cargo.lock" /opt/azazel-edge/rust/azazel-edge-core/Cargo.lock
  install -m 0644 "$REPO_ROOT/rust/azazel-edge-core/src/"*.rs /opt/azazel-edge/rust/azazel-edge-core/src/
  cargo build --release --locked --manifest-path /opt/azazel-edge/rust/azazel-edge-core/Cargo.toml
  install -m 0755 /opt/azazel-edge/rust/azazel-edge-core/target/release/azazel-edge-core /usr/local/bin/azazel-edge-core
else
  echo "Skip the Rust core (ENABLE_RUST_CORE=0): not built, its unit not installed or enabled."
  if [[ -e /etc/systemd/system/azazel-edge-core.service ]]; then
    echo "NOTICE: an azazel-edge-core.service from an earlier install is left as it is."
  fi
fi

# Fail-closed: a unit that does not stay active stops the install with an
# error instead of being reported as installed. Waits up to 30 s for it to
# become active, then checks it is still active and has not restarted 10 s
# later.
wait_active() {
  local unit="$1" i restarts status
  for ((i = 0; i < 30; i++)); do
    systemctl is-active --quiet "$unit" && break
    sleep 1
  done
  restarts="$(systemctl show -p NRestarts --value "$unit" 2>/dev/null || echo 0)"
  # A unit that fails soon after start is restarted after RestartSec (2-3 s
  # in the Azazel units); 10 s also covers a failure a few seconds in.
  sleep 10
  if systemctl is-active --quiet "$unit" \
      && [[ "$(systemctl show -p NRestarts --value "$unit" 2>/dev/null || echo 0)" == "$restarts" ]]; then
    echo "$unit is active"
    return 0
  fi
  status="$(systemctl show -p ExecMainStatus --value "$unit" 2>/dev/null || true)"
  echo "ERROR: $unit did not stay active (state: $(systemctl is-active "$unit" 2>/dev/null || true), exit status: ${status:-?}). See: journalctl -u $unit" >&2
  if [[ "$status" == "78" ]]; then
    echo "ERROR: exit status 78 (EX_CONFIG): the SOC policy or ATT&CK mapping YAML under /opt/azazel-edge/config (or the path set by AZAZEL_SOC_POLICY_PATH / AZAZEL_ATTACK_MAPPING_PATH) is invalid; fix it and restart $unit." >&2
  fi
  exit 1
}

echo "[12/16] Enable services"
if [[ "$ENABLE_SERVICES" == "1" ]]; then
  systemctl enable --now azazel-edge-control-daemon.service
  systemctl enable --now azazel-edge-web.service
  # Without the GPIO stack (no Raspberry Pi repository) the EPD cannot draw
  # and every refresh would fail: its timer stays off.
  if [[ "$EPD_GPIO_STACK" == "1" ]]; then
    systemctl enable --now azazel-edge-epd-refresh.timer
  else
    systemctl disable --now azazel-edge-epd-refresh.timer >/dev/null 2>&1 || true
    echo "NOTICE: azazel-edge-epd-refresh.timer is not enabled (no EPD GPIO stack on this host)."
  fi
  systemctl enable --now azazel-edge-ai-agent.service
  # Order (Edge#471 stages 1-2): the control daemon (azazel-control group,
  # peer table, the agent's new advisory/snapshot path), then the agent as
  # azazel-agent (its sockets and directories), then the Web UI as
  # azazel-web.
  systemctl restart azazel-edge-control-daemon.service
  systemctl restart azazel-edge-ai-agent.service
  systemctl restart azazel-edge-web.service
  if [[ "$ENABLE_RUST_CORE" == "1" ]]; then
    # The core (root) connects to ai-bridge.sock per event. Restarted so a
    # rebuilt binary runs, and so a unit left failed by an earlier install
    # (enabled before its binary existed) starts.
    systemctl reset-failed azazel-edge-core.service >/dev/null 2>&1 || true
    systemctl enable azazel-edge-core.service
    systemctl restart azazel-edge-core.service
  fi
  wait_active azazel-edge-control-daemon.service
  wait_active azazel-edge-ai-agent.service
  wait_active azazel-edge-web.service
  if [[ "$ENABLE_RUST_CORE" == "1" ]]; then
    wait_active azazel-edge-core.service
  fi
fi

echo "[13/16] Install local CA and TLS cert (optional)"
install -m 0755 "$REPO_ROOT/installer/internal/install_local_ca.sh" /opt/azazel-edge/install_local_ca.sh
if [[ "$ENABLE_LOCAL_CA" == "1" ]]; then
  /opt/azazel-edge/install_local_ca.sh
fi

echo "[14/16] Install HTTPS reverse proxy (optional)"
install -m 0755 "$REPO_ROOT/installer/internal/install_https_proxy.sh" /opt/azazel-edge/install_https_proxy.sh
if [[ "$ENABLE_HTTPS" == "1" ]]; then
  /opt/azazel-edge/install_https_proxy.sh
fi

echo "[15/16] Install ntfy (optional)"
if [[ "$ENABLE_NTFY" == "1" ]]; then
  "$REPO_ROOT/installer/internal/install_ntfy.sh"
  if [[ "$ENABLE_SERVICES" == "1" ]]; then
    systemctl restart azazel-edge-web.service
  fi
fi

echo "[16/16] Install security stack (OpenCanary + Suricata, optional)"
install -m 0755 "$REPO_ROOT/installer/internal/install_security_stack.sh" /opt/azazel-edge/install_security_stack.sh
install -m 0644 "$REPO_ROOT/security/docker-compose.yml" /opt/azazel-edge/security/docker-compose.yml
install -m 0644 "$REPO_ROOT/security/opencanary/Dockerfile" /opt/azazel-edge/security/opencanary/Dockerfile
install -m 0644 "$REPO_ROOT/security/opencanary/opencanary.conf" /opt/azazel-edge/security/opencanary/opencanary.conf
install -m 0644 "$REPO_ROOT/security/suricata/azazel-lite.rules" /opt/azazel-edge/security/suricata/azazel-lite.rules
if [[ "$ENABLE_SECURITY_STACK" == "1" ]]; then
  # REPO_ROOT explicitly: run from /opt/azazel-edge, the script's own default
  # (two levels up) is "/", and /opt/azazel-edge lacks the assets it installs
  # (bin/, systemd/, installer/), so without it the run depended on the
  # current directory being the checkout.
  REPO_ROOT="$REPO_ROOT" ENABLE_SERVICES="$ENABLE_SERVICES" SKIP_LUKS="$SKIP_LUKS" /opt/azazel-edge/install_security_stack.sh
fi

echo "[17/17] Verify runtime sync"
if [[ "$ENABLE_RUST_CORE" == "1" ]]; then
  /opt/azazel-edge/verify_runtime_sync.sh "$REPO_ROOT" /opt/azazel-edge with-rust-core
else
  /opt/azazel-edge/verify_runtime_sync.sh "$REPO_ROOT" /opt/azazel-edge without-rust-core
fi

echo "Installed Azazel-Edge stack (WebUI/TUI/EPD/control/HTTPS/security) under /opt/azazel-edge and /usr/local/bin."
