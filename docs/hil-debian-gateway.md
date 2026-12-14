# Debian 13 amd64 observe-only gateway

This opt-in layout uses a dedicated WAN link, a separate protected
Ethernet link on `br0`, and optionally a local hostapd AP. It is for an
isolated approved upstream during qualification. Use the host console to
configure and recover the gateway, then manage it from the protected LAN.

## Prepare locally

Use Debian’s systemd-networkd and install `iproute2`, `procps`,
`nftables`, `dnsmasq-base`, `suricata` and, for an AP, `hostapd` and
`iw`. Reserve the two physical ports and the
optional AP for this layout before cabling them. Each port must have one
network manager. Review and retire conflicting profiles for those ports
from the console. Before changing the host, keep copies of the affected
network, firewall and service configuration and record the commands that
restore them. Use a fresh isolated segment with no other DHCP server.

Render the gateway files into a new local directory. This example names
an isolated on-link IPv4 upstream and a resolver on that segment.

```sh
python3 installer/internal/render_debian_gateway.py \
  --wan enp2s0 --protected enp3s0 --wan-address 192.168.44.2/24 \
  --approved-upstream 192.168.44.64/26 --resolver 192.168.44.70 \
  --out ./gateway-configuration
```

For an AP, also pass `--ap`, `--country` and `--ssid`. Provision a WPA2
pre-shared key directly in the root-owned 0600
`/etc/hostapd/azazel-gateway.psk` file before enabling the AP. Its entry uses
`00:00:00:00:00:00` followed by a space and the site-specific 64-hex WPA PSK.
Use the local console and keep the key out of command arguments and logs.

### Wireless WAN alternative

Install Debian’s `wpasupplicant` package. Pass `--wireless-wan` and select the
station interface with `--wan`. For a concurrent protected AP, name a
separate radio with `--ap` and keep that AP on `br0`. Reserve the WAN station
for this gateway service. Disable any other supplicant instance or network
manager that controls the same radio before enabling this unit.

From the console, create the root-owned 0600 file
`/etc/wpa_supplicant/azazel-gateway-wan.conf` directly with these fields.
Replace the sample SSID and the key placeholder locally. Use a quoted SSID
with letters, digits, spaces, dots, underscores or hyphens, or the unquoted
hex bytes of the SSID. The file has one station and no fallback network.

```text
ctrl_interface=/run/azazel-debian-gateway
update_config=0
network={
    ssid="Isolated upstream"
    key_mgmt=WPA-PSK
    proto=RSN
    pairwise=CCMP
    psk=<site-specific 64-hex WPA PSK>
}
```

The gateway starts the foreground supplicant only after the firewall loads.
It waits up to 20 seconds for WPA association before assigning the WAN
address or turning on forwarding. If startup fails or the supplicant exits,
the service disables forwarding and removes the WAN address. The
supplicant control socket is local and root-only.

The protected address is `172.16.0.254/24`. Only protected Ethernet and
the optional AP belong to `br0`. The WAN carries a static on-link address
without a default route. Forwarding accepts new IPv4 connections from
the protected LAN to the approved prefix and only their established or
related return traffic. WAN administration and IPv6 forwarding are
closed. DNS listens on the protected address and uses only the chosen
upstream resolver.

## Apply with the console available

Install the renderer as the root-owned helper used by the generated services
for either wired or wireless uplink.

```sh
sudo install -d -m 0755 /usr/local/libexec
sudo install -o root -g root -m 0755 installer/internal/render_debian_gateway.py \
  /usr/local/libexec/azazel-debian-gateway
```

1. Review port ownership, bridge address, the approved upstream and resolver.
   Check the rendered firewall with `nft --check --file`. Install it as
   `/etc/nftables.d/azazel-debian-gateway.nft` and include that exact file
   from the reviewed `/etc/nftables.conf`. Keep the include for reloads
   and avoid competing firewall managers. The gateway table is separate
   from Edge’s enforcement tables.
2. Place the rendered `network/` files in `/etc/systemd/network/`, and the
   sysctl file in `/etc/sysctl.d/`. Create `/etc/azazel-edge/` owned by root
   and install the rendered DNS file as
   `/etc/azazel-edge/azazel-gateway-dnsmasq.conf`. The named gateway DNS unit
   invokes the daemon from `dnsmasq-base` directly. Keep any separate DNS
   or DHCP instance off the protected link. For an AP, install the rendered
   hostapd file at `/etc/hostapd/azazel-gateway.conf`. The named gateway AP
   unit invokes hostapd directly with this file, including when Debian's
   generic hostapd unit is masked.
3. Install the rendered `azazel-debian-gateway.service`,
   `azazel-debian-gateway-dns.service` and, when rendered,
   `azazel-debian-gateway-ap.service` in `/etc/systemd/system/`.
   Reload the service manager and enable and start
   `azazel-debian-gateway.service` from the console. It starts its required
   DNS and optional AP units. The services verify the protected Ethernet
   membership and address on `br0` with a bounded wait. When configured,
   the AP unit waits for hostapd to report enabled and checks that the AP
   joined the bridge. The gateway unit finishes before
   `azazel-activated.service` on boot. The persistent sysctl default
   disables forwarding, and networkd leaves the WAN unaddressed. Gateway
   startup loads firewall policy before addressing the WAN or enabling IPv4
   forwarding. A service failure or stop disables forwarding and takes
   down the WAN.
4. Verify the bridge and port membership using `ip -brief address` and
   `bridge link`, and verify local management, DNS and DHCP using a protected
   client. Verify one harmless client connection to an approved upstream
   test service. Confirm an unsolicited WAN client connection cannot
   reach the protected LAN or the management service.
5. If the approved route or protected management fails, disconnect the WAN
   from the console and disable IPv4 forwarding. Stop the gateway DNS/AP
   and restore the saved network and firewall configuration. Verify console
   or protected-LAN management before reconnecting any uplink.

Rendering does not apply or enable these settings. The Edge Core package
continues to contain the same binary and Redirect Policy file. Gateway
configuration is an explicit owner operation.

Build the 0.2.3 package on the deployment architecture and request its
gateway manifest capability explicitly.

```sh
cargo build --release --locked --manifest-path rust/azazel-edge-core/Cargo.toml
python3 packaging/nexus-core/nexus_core_package.py \
  --architecture x86_64 --gateway-observation --out ./edge-package
```

The builder checks the capability on a private copy of the same executable
it archives. Nexus separately authenticates the manifest and verifies the
approved archive before it can run the gateway source.

## Source and consumer

The Nexus watcher supplies a protected acquisition record for the admitted
`br0` and its current ifindex. The source unit runs
`azazel-edge-core --gateway-source`. It starts one Debian Suricata child with
AF_PACKET bound to that interface and only the bundled observe-only config
and lite rules. The source remains unready until the actual child owns a
packet socket on the admitted ifindex and has the fresh epoch’s EVE file
open. Logs and capture data remain in the private boot runtime directory.

The Edge consumer uses `azazel-edge-core --gateway-core`. It binds the
fresh file’s device and inode to the same admission, starts at EOF, and
skips any partial line already present at startup. An absent, replaced,
truncated or withdrawn source stops acquisition. The producer never opens
the passive log for this route. Legacy passive acquisition continues
independently.

The source rotates the EVE file itself, so a capture is not limited by the
file's 64 MiB bound. When the live file reaches 32 MiB the source publishes
a rotating `capture.json`, renames the file to `eve-<segment>.json`, creates
a fresh `eve.json` and sends Suricata SIGHUP. Suricata reopens `eve.json` at
its next write; stats are written every 30 seconds. Once the child holds only
the new file the source publishes the sealed successor: the next segment's
device and inode, and the old segment's identity and final length. The
consumer drains the sealed segment to that length, then reads the new one
from its start, so nothing is lost or read twice. Only one sealed segment
is kept. Any other change of the file or the evidence still stops
acquisition, as does a rotation Suricata has not taken up within 90 seconds;
the 64 MiB bound on the live file stays in force.

Gateway events and forwarding statistics carry
`azazel-edge/acquisition/v1` provenance at the private intake socket.
The source supervisor holds a POSIX byte-range lock on its small readiness
proof while supervising the admitted capture. The kernel releases the lock
when the supervisor exits, and Nexus checks it at intake.
The supervisor refuses to reuse a prior capture epoch or to start while
an earlier readiness proof remains on disk. Preserve evidence and take
the services down before an operator recovers a crashed capture from the
console and obtains a new admission.
The new route does not reconcile legacy release state or execute any
enforcement or network configuration from alerts.
