"""Rendering tests never mutate interfaces or start a system service."""

import runpy
import subprocess
import sys
from pathlib import Path

import pytest


RENDERER = Path(__file__).resolve().parents[1] / "installer/internal/render_debian_gateway.py"


def render(out, *, wan="enp2s0", protected="enp3s0", network="192.168.44.64/26", ap=(),
           station=False):
    return subprocess.run(
        [sys.executable, str(RENDERER), "--out", str(out),
         "--wan", wan, "--protected", protected,
         "--wan-address", "192.168.44.2/24", "--approved-upstream", network,
         "--resolver", "192.168.44.70", *(("--wireless-wan",) if station else ()), *ap],
        capture_output=True, text=True, check=False,
    )


def test_gateway_is_opt_in_and_scopes_forwarding_and_dns(tmp_path):
    out = tmp_path / "configuration"
    assert render(out).returncode == 0
    uplink = (out / "network/10-azazel-uplink.network").read_text()
    assert "Gateway=" not in uplink and "Address=" not in uplink
    assert "ActivationPolicy=manual" in uplink
    assert "Bridge=br0" in (out / "network/10-azazel-protected.network").read_text()
    assert "Address=172.16.0.254/24" in (out / "network/10-azazel-gateway.network").read_text()
    dns = (out / "azazel-gateway.dnsmasq.conf").read_text()
    assert "interface=br0\nlisten-address=172.16.0.254" in dns
    assert "no-resolv\nserver=192.168.44.70" in dns
    nft = (out / "azazel-gateway.nft").read_text()
    assert nft.count("policy drop;") == 2
    assert 'iifname "br0" oifname "enp2s0" ip saddr 172.16.0.0/24 ip daddr 192.168.44.64/26' in nft
    assert 'iifname "enp2s0" oifname "br0" ip saddr 192.168.44.64/26 ip daddr 172.16.0.0/24 ct state { established, related }' in nft
    assert not (out / "azazel-gateway.hostapd.conf").exists()
    assert render(out).returncode == 2


def test_boot_failure_cannot_enable_forwarding_or_address_the_wan(tmp_path):
    out = tmp_path / "configuration"
    assert render(out).returncode == 0
    sysctl = (out / "99-azazel-gateway.conf").read_text()
    assert "net.ipv4.ip_forward=0\n" in sysctl
    assert "net/ipv6/conf/enp2s0/disable_ipv6=1\n" in sysctl
    policy = (out / "azazel-gateway.nft").read_text()
    assert policy.startswith("destroy table inet azazel_gateway\ntable inet azazel_gateway")
    unit = (out / "azazel-debian-gateway.service").read_text().splitlines()
    assert "BindsTo=systemd-networkd.service nftables.service" in unit
    assert "PartOf=systemd-networkd.service nftables.service" in unit
    assert "After=systemd-sysctl.service systemd-networkd.service nftables.service" in unit
    assert [line for line in unit if line.startswith("ExecStart=")] == [
        "ExecStart=/usr/sbin/nft --file /etc/nftables.d/azazel-debian-gateway.nft",
        "ExecStart=/usr/sbin/ip address replace 192.168.44.2/24 dev enp2s0",
        "ExecStart=/usr/sbin/ip link set dev enp2s0 up",
        "ExecStart=/usr/sbin/sysctl --write net.ipv4.ip_forward=1",
    ]
    assert [line for line in unit if line.startswith("ExecStopPost=")] == [
        "ExecStopPost=/usr/sbin/sysctl --write net.ipv4.ip_forward=0",
        "ExecStopPost=-/usr/sbin/ip link set dev enp2s0 down",
        "ExecStopPost=-/usr/sbin/ip address del 192.168.44.2/24 dev enp2s0",
    ]


def test_ap_requires_a_separately_provisioned_key(tmp_path):
    out = tmp_path / "configuration"
    args = ("--ap", "wlp1s0", "--country", "JP", "--ssid", "Edge lab")
    assert render(out, ap=args).returncode == 0
    access_point = (out / "azazel-gateway.hostapd.conf").read_text()
    assert "interface=wlp1s0\nbridge=br0" in access_point
    assert "wpa_psk_file=/etc/hostapd/azazel-gateway.psk" in access_point
    assert "wpa_passphrase=" not in access_point


def test_wireless_uplink_starts_only_after_firewall_with_separate_ap(tmp_path):
    out = tmp_path / "configuration"
    ap = ("--ap", "wlp2s0", "--country", "JP", "--ssid", "Edge lab")
    result = render(out, wan="wlp1s0", ap=ap, station=True)
    assert result.returncode == 0, result.stderr
    unit = (out / "azazel-debian-gateway.service").read_text().splitlines()
    uplink = (out / "network/10-azazel-uplink.network").read_text()
    access_point = (out / "azazel-gateway.hostapd.conf").read_text()
    assert "Type=exec" in unit and "TimeoutStartSec=30s" in unit
    assert "RuntimeDirectoryMode=0700" in unit
    assert [line for line in unit if line.startswith("ExecStart")] == [
        "ExecStartPre=/usr/bin/python3 -I /usr/local/libexec/azazel-debian-gateway station check",
        "ExecStartPre=/usr/sbin/nft --file /etc/nftables.d/azazel-debian-gateway.nft",
        "ExecStart=/usr/sbin/wpa_supplicant -D nl80211 -i wlp1s0 -c /etc/wpa_supplicant/azazel-gateway-wan.conf",
        "ExecStartPost=/usr/bin/python3 -I /usr/local/libexec/azazel-debian-gateway station wait wlp1s0",
        "ExecStartPost=/usr/sbin/ip address replace 192.168.44.2/24 dev wlp1s0",
        "ExecStartPost=/usr/sbin/ip link set dev wlp1s0 up",
        "ExecStartPost=/usr/sbin/sysctl --write net.ipv4.ip_forward=1",
    ]
    assert "ExecStopPost=-/usr/sbin/ip link set dev wlp1s0 down" in unit
    assert "Name=wlp1s0" in uplink and "Bridge=" not in uplink and "Address=" not in uplink
    assert "interface=wlp2s0\nbridge=br0" in access_point
    assert "psk=" not in "\n".join(unit)


def test_station_wait_requires_an_exact_supplicant_completion(monkeypatch):
    module = runpy.run_path(str(RENDERER))
    replies = iter(("wpa_state=SCANNING", "not_wpa_state=COMPLETED", "wpa_state=COMPLETED"))
    called = []

    def status(argv, **options):
        called.append(argv)
        assert options["capture_output"]
        return subprocess.CompletedProcess(argv, 0, next(replies), "")

    monkeypatch.setattr(module["subprocess"], "run", status)
    monkeypatch.setattr(module["time"], "sleep", lambda _: None)
    module["wait_station"]("wlp1s0")
    assert called == [[
        "/usr/sbin/wpa_cli", "-p", "/run/azazel-debian-gateway", "-i", "wlp1s0", "status",
    ]] * 3


@pytest.mark.parametrize("options", [
    {"wan": "br0"}, {"wan": "enp3s0"}, {"wan": "enp2s0\nfoo"},
    {"network": "0.0.0.0/0"}, {"network": "192.168.44.128/26"},
    {"ap": ("--ap", "wlp1s0")}, {"ap": ("--country", "JP")},
    {"wan": "wlp1s0", "station": True,
     "ap": ("--ap", "wlp1s0", "--country", "JP", "--ssid", "Edge lab")},
])
def test_refusal_writes_nothing(tmp_path, options):
    out = tmp_path / "configuration"
    assert render(out, **options).returncode == 2
    assert not out.exists()
