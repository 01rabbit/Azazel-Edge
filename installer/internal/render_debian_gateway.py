#!/usr/bin/env python3
"""Render the opt-in Debian 13 gateway configuration into a new directory."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

LAN = ipaddress.IPv4Network("172.16.0.0/24")
LAN_ADDRESS = "172.16.0.254"
PRIVATE_UPLINKS = tuple(ipaddress.IPv4Network(item) for item in
                        ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
IFNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
SSID = re.compile(r"[A-Za-z0-9 _.-]{1,32}")
STATION_RUNTIME = "/run/azazel-debian-gateway"
STATION_CREDENTIALS = Path("/etc/wpa_supplicant/azazel-gateway-wan.conf")
HELPER = "/usr/local/libexec/azazel-debian-gateway"
AP_RUNTIME = "/run/azazel-debian-gateway-ap"
GATEWAY_UNIT = "azazel-debian-gateway.service"
AP_UNIT = "azazel-debian-gateway-ap.service"
DNS_UNIT = "azazel-debian-gateway-dns.service"


def check_station_credentials(path: Path) -> None:
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
        raise ValueError("the station credential directory must be protected")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("the station credential file must be root-owned mode 0600")
        lines = stream.read(2049)
    pattern = (
        rb"ctrl_interface=/run/azazel-debian-gateway\n"
        rb"update_config=0\nnetwork=\{\n"
        rb"[ \t]+ssid=(?:\"[A-Za-z0-9 _.-]{1,32}\"|(?:[0-9a-fA-F]{2}){1,32})\n"
        rb"[ \t]+key_mgmt=WPA-PSK\n"
        rb"[ \t]+proto=RSN\n"
        rb"[ \t]+pairwise=CCMP\n"
        rb"[ \t]+psk=[0-9a-fA-F]{64}\n\}\n"
    )
    if not re.fullmatch(pattern, lines):
        raise ValueError("the station needs one complete private WPA2-Personal configuration")


def wait_until(ready, reason: str) -> None:
    deadline = time.monotonic() + 20.0
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            if ready(min(1, remaining)):
                return
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
        time.sleep(min(0.2, max(0, deadline - time.monotonic())))
    raise ValueError(reason)


def control_state(argv: list[str], expected: str, timeout: float) -> bool:
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    return result.returncode == 0 and expected in result.stdout.splitlines()


def wait_station(interface: str) -> None:
    if not IFNAME.fullmatch(interface):
        raise ValueError("invalid station interface")
    command = ["/usr/sbin/wpa_cli", "-p", STATION_RUNTIME, "-i", interface, "status"]
    wait_until(lambda timeout: control_state(command, "wpa_state=COMPLETED", timeout),
               "the approved station did not associate")


def bridge_member(interface: str) -> bool:
    master = Path("/sys/class/net") / interface / "master"
    return master.resolve(strict=True) == Path("/sys/class/net/br0").resolve(strict=True)


def wait_protected_bridge(interface: str) -> None:
    if not IFNAME.fullmatch(interface):
        raise ValueError("invalid protected interface")

    def ready(timeout: float) -> bool:
        if not Path("/sys/class/net/br0/bridge").is_dir() or not bridge_member(interface):
            return False
        result = subprocess.run(
            ["/usr/sbin/ip", "-j", "-4", "address", "show", "dev", "br0"],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
        if result.returncode != 0:
            return False
        interfaces = json.loads(result.stdout)
        return any(item.get("ifname") == "br0" and "UP" in item.get("flags", [])
                   and any(address.get("local") == LAN_ADDRESS and address.get("prefixlen") == 24
                           for address in item.get("addr_info", [])) for item in interfaces)

    wait_until(ready, "the protected bridge did not become ready")


def wait_access_point(interface: str) -> None:
    if not IFNAME.fullmatch(interface):
        raise ValueError("invalid access point interface")
    command = ["/usr/sbin/hostapd_cli", "-p", AP_RUNTIME, "-i", interface, "status"]
    wait_until(lambda timeout: bridge_member(interface) and control_state(command, "state=ENABLED", timeout),
               "the protected access point did not become ready")


def render(args: argparse.Namespace) -> dict[str, str]:
    ports = [args.wan, args.protected]
    if args.ap:
        ports.append(args.ap)
    if (len(set(ports)) != len(ports)
            or any(port in {"lo", "br0"} or not IFNAME.fullmatch(port) for port in ports)):
        raise ValueError("select distinct physical WAN, protected and optional AP ports")

    wan = ipaddress.IPv4Interface(args.wan_address)
    approved = ipaddress.IPv4Network(args.approved_upstream)
    resolver = ipaddress.IPv4Address(args.resolver)
    if (wan.network.overlaps(LAN) or not approved.subnet_of(wan.network)
            or resolver not in approved or resolver in {wan.ip, wan.network.network_address,
                                                         wan.network.broadcast_address}
            or wan.ip in {wan.network.network_address, wan.network.broadcast_address}):
        raise ValueError("select an isolated on-link upstream and resolver outside the protected LAN")
    if (not any(wan.network.subnet_of(private) for private in PRIVATE_UPLINKS)
            or wan.network.prefixlen < 24):
        raise ValueError("the isolated test uplink needs a private IPv4 subnet at least as narrow as /24")
    if args.ap and (not args.country or not re.fullmatch(r"[A-Z]{2}", args.country)
                    or not args.ssid or not SSID.fullmatch(args.ssid)):
        raise ValueError("the AP needs an uppercase country code and a 1–32 character SSID")
    if not args.ap and (args.country or args.ssid):
        raise ValueError("AP settings require an explicit AP interface")

    bridge = f"/usr/bin/python3 -I {HELPER} network bridge {args.protected}"
    firewall = "/usr/sbin/nft --file /etc/nftables.d/azazel-debian-gateway.nft"
    waiting_for = " ".join(["systemd-networkd.service", "nftables.service", DNS_UNIT]
                           + ([AP_UNIT] if args.ap else []))
    address = f"/usr/sbin/ip address replace {wan} dev {args.wan}"
    link_up = f"/usr/sbin/ip link set dev {args.wan} up"
    forward = "/usr/sbin/sysctl --write net.ipv4.ip_forward=1"
    if args.wireless_wan:
        start = f"""Type=exec
RuntimeDirectory=azazel-debian-gateway
RuntimeDirectoryMode=0700
TimeoutStartSec=50s
ExecStartPre={bridge}
ExecStartPre=/usr/bin/python3 -I {HELPER} station check
ExecStartPre={firewall}
ExecStart=/usr/sbin/wpa_supplicant -D nl80211 -i {args.wan} -c {STATION_CREDENTIALS}
ExecStartPost=/usr/bin/python3 -I {HELPER} station wait {args.wan}
ExecStartPost={address}
ExecStartPost={link_up}
ExecStartPost={forward}
"""
    else:
        start = f"""Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=30s
ExecStartPre={bridge}
ExecStart={firewall}
ExecStart={address}
ExecStart={link_up}
ExecStart={forward}
"""

    routes = {
        "network/10-azazel-gateway.netdev": "[NetDev]\nName=br0\nKind=bridge\n",
        "network/10-azazel-gateway.network": f"""[Match]
Name=br0

[Network]
Address={LAN_ADDRESS}/24
ConfigureWithoutCarrier=yes
DHCP=no
LinkLocalAddressing=no
IPv6AcceptRA=no
""",
        "network/10-azazel-protected.network": f"""[Match]
Name={args.protected}

[Network]
Bridge=br0
DHCP=no
LinkLocalAddressing=no
IPv6AcceptRA=no
""",
        "network/10-azazel-uplink.network": f"""[Match]
Name={args.wan}

[Link]
ActivationPolicy=manual
RequiredForOnline=no

[Network]
DHCP=no
LinkLocalAddressing=no
IPv6AcceptRA=no
""",
        GATEWAY_UNIT: f"""[Unit]
Description=Azazel Debian isolated IPv4 gateway
BindsTo={waiting_for}
PartOf=systemd-networkd.service nftables.service
After=systemd-sysctl.service {waiting_for}
Before=azazel-activated.service

[Service]
{start}ExecStopPost=/usr/sbin/sysctl --write net.ipv4.ip_forward=0
ExecStopPost=-/usr/sbin/ip link set dev {args.wan} down
ExecStopPost=-/usr/sbin/ip address del {wan} dev {args.wan}

[Install]
WantedBy=multi-user.target
""",
        DNS_UNIT: f"""[Unit]
Description=Azazel protected gateway DNS and DHCP
BindsTo=systemd-networkd.service
After=systemd-networkd.service
PartOf={GATEWAY_UNIT}

[Service]
Type=exec
TimeoutStartSec=30s
ExecStartPre={bridge}
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/azazel-edge/azazel-gateway-dnsmasq.conf
""",
        "azazel-gateway.dnsmasq.conf": f"""interface=br0
listen-address={LAN_ADDRESS}
except-interface=lo
bind-interfaces
no-resolv
server={resolver}
dhcp-range=172.16.0.101,172.16.0.200,255.255.255.0,12h
dhcp-option=option:router,{LAN_ADDRESS}
dhcp-option=option:dns-server,{LAN_ADDRESS}
""",
        "azazel-gateway.nft": f"""destroy table inet azazel_gateway
table inet azazel_gateway {{
    chain input {{
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        ct state invalid drop
        iifname "br0" ip daddr {LAN_ADDRESS} ip saddr {LAN} tcp dport {{ 22, 53 }} accept
        iifname "br0" ip daddr {LAN_ADDRESS} ip saddr {LAN} udp dport 53 accept
        iifname "br0" udp sport 68 udp dport 67 accept
        iifname "br0" ip daddr {LAN_ADDRESS} ip saddr {LAN} icmp type echo-request accept
        iifname "{args.wan}" ip saddr {resolver} ip daddr {wan.ip} udp sport 53 ct state established accept
        iifname "{args.wan}" ip saddr {resolver} ip daddr {wan.ip} tcp sport 53 ct state established accept
    }}
    chain forward {{
        type filter hook forward priority filter; policy drop;
        ct state invalid drop
        iifname "br0" oifname "{args.wan}" ip saddr {LAN} ip daddr {approved} ct state {{ new, established, related }} accept
        iifname "{args.wan}" oifname "br0" ip saddr {approved} ip daddr {LAN} ct state {{ established, related }} accept
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        iifname "br0" oifname "{args.wan}" ip saddr {LAN} ip daddr {approved} masquerade
    }}
}}
""",
        "99-azazel-gateway.conf": (f"net.ipv4.ip_forward=0\nnet.ipv6.conf.all.forwarding=0\n"
                                   f"net/ipv6/conf/{args.wan}/disable_ipv6=1\n"),
    }
    if args.ap:
        routes[AP_UNIT] = f"""[Unit]
Description=Azazel protected gateway access point
BindsTo=systemd-networkd.service
After=systemd-networkd.service
PartOf={GATEWAY_UNIT}

[Service]
Type=exec
RuntimeDirectory=azazel-debian-gateway-ap
RuntimeDirectoryMode=0700
TimeoutStartSec=45s
ExecStartPre={bridge}
ExecStart=/usr/sbin/hostapd /etc/hostapd/azazel-gateway.conf
ExecStartPost=/usr/bin/python3 -I {HELPER} network ap {args.ap}
"""
        routes["azazel-gateway.hostapd.conf"] = f"""interface={args.ap}
bridge=br0
driver=nl80211
ctrl_interface={AP_RUNTIME}
ctrl_interface_group=0
ssid={args.ssid}
country_code={args.country}
ieee80211d=1
hw_mode=g
channel=6
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_psk_file=/etc/hostapd/azazel-gateway.psk
"""
    return routes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wan", required=True)
    parser.add_argument("--wireless-wan", action="store_true", help="configure the WAN as a WPA2 station")
    parser.add_argument("--protected", required=True)
    parser.add_argument("--wan-address", required=True, help="static IPv4 address and prefix")
    parser.add_argument("--approved-upstream", required=True, help="isolated IPv4 prefix on the WAN link")
    parser.add_argument("--resolver", required=True, help="on-link resolver in the approved prefix")
    parser.add_argument("--ap")
    parser.add_argument("--country")
    parser.add_argument("--ssid")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        settings = render(args)
        args.out.mkdir(mode=0o700)
        for name, contents in settings.items():
            path = args.out / name
            path.parent.mkdir(exist_ok=True, mode=0o700)
            with path.open("x", encoding="ascii") as output:
                output.write(contents)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["station", "check"]:
        try:
            check_station_credentials(STATION_CREDENTIALS)
        except (OSError, ValueError):
            raise SystemExit("The private gateway station credential file was refused.") from None
    elif len(sys.argv) == 4 and sys.argv[1:3] == ["station", "wait"]:
        try:
            wait_station(sys.argv[3])
        except (OSError, ValueError):
            raise SystemExit("The gateway station did not become available.") from None
    elif len(sys.argv) == 4 and sys.argv[1] == "network":
        checks = {"bridge": wait_protected_bridge, "ap": wait_access_point}
        try:
            checks[sys.argv[2]](sys.argv[3])
        except (KeyError, OSError, ValueError):
            raise SystemExit("The protected gateway network did not become available.") from None
    else:
        raise SystemExit(main())
