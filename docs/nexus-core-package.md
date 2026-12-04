# The per-CPU Edge Core package Azazel-Nexus verifies

Status: **implemented** (`packaging/nexus-core/nexus_core_package.py`,
`tests/test_nexus_core_package_v1.py`). This is [Edge#424](https://github.com/01rabbit/Azazel-Edge/issues/424),
raised from [Azazel-Nexus#25](https://github.com/01rabbit/Azazel-Nexus/issues/25)
and consumed by [Azazel-Nexus#44](https://github.com/01rabbit/Azazel-Nexus/issues/44).

## 1. It has nothing to do with `installer/`

Nexus does not change network configuration when it installs anything. **The
existing Edge network installer is neither used nor ported here.** The
packager takes an already-built binary and a fixed set of configuration files
and writes the legacy Nexus artifact and manifest. The separate release mode
builds the committed source and creates a complete handoff archive with license
notices. Packaging runs no network configuration.

`tests/test_nexus_core_package_v1.py` asserts the packager references none of
`installer/internal`, `nmcli`, `iptables` or `nft`.

## 2. What Nexus looks at, and what it may conclude

Nexus verifies five things and nothing else:

| item | established by |
| --- | --- |
| the package is present | the artifact exists locally |
| the version matches | `manifest.version`, and the binary's own `--version` |
| the digest matches | `manifest.digest` re-derived from the artifact |
| the health contract answers | running `bin/azazel-edge-core --health` |
| the payload is running | **not by this package** — see §5 |

**Accepting the package establishes at most the first four.** The manifest
says so in its own `not_established_by_accepting_this_package` field, and a
test asserts that field mentions both *running* and *edge-baseline-ready*.

`edge-baseline-ready` needs all five together. A package on disk is not a
running Edge, and this artifact never claims to make it one.

## 3. The digest is **not signed**

Edge#424 asks for this to be explicit, because Nexus distinguishes *the tag is
signed* from *the digest is signed*.

**Neither is true here.** Signing-key operations are out of scope for this
artifact. The manifest carries `"signed": false` and the reason.

What an unsigned digest establishes is **integrity against accidental
change** — a truncated download, a half-written file, the wrong build copied
into place. What it does not establish is integrity against an adversary who
can rewrite the package and the manifest together. A consumer must degrade
rather than read it as authenticity.

## 4. Deterministic, because a digest is being compared

The same inputs produce byte-identical output: sorted archive entries, zeroed
mtimes, zeroed uid/gid, empty uname/gname, fixed modes, and a gzip header with
no timestamp. Each of those is a place a build host would otherwise leak into
a digest Nexus is about to compare.

The payload is **listed, never globbed**. A package whose contents depend on
the state of a working copy is a package whose digest means something
different on every machine.

The builder also runs the binary's `--version` and refuses if it disagrees
with `Cargo.toml`. A binary built from a different checkout than the manifest
being written is the one mistake a digest cannot catch, because both would be
internally consistent.

## 5. The health contract

**A fixed CLI contract, not network HTTP.** `bin/azazel-edge-core --health`
prints JSON on stdout and exits.

```json
{
  "contract": "azazel-edge-core/health/v1",
  "status": "healthy",
  "version": "0.1.0",
  "observe_only": true,
  "checks": [{"name": "enforcement_disabled", "ok": true, "detail": "AZAZEL_DEFENSE_ENFORCE=false"}]
}
```

**Healthy requires all four of:** the process exits 0, stdout parses as JSON,
its `contract` equals the contract string, and its `status` is `healthy`. All
four, because a truncated or garbled stdout must not be able to read as
healthy — which is the condition Edge#424 asks for by name.

**Anything unevaluated is unhealthy.** A check that cannot be run reports
`ok: false` with the reason. No path omits a check and still reports healthy,
because a reader counting green checks would not notice one missing.

**The check is one-shot and reads nothing, writes nothing, opens no socket and
starts no loop.** A health check that changed the node would be a health check
nobody could run.

**It establishes the binary, never the daemon.** It proves this executable is
present, is this version, and can evaluate its own posture. It says nothing
about whether anything is running, so Nexus determines that separately.

### The posture checks

| check | fails when |
| --- | --- |
| `enforcement_disabled` | `AZAZEL_DEFENSE_ENFORCE` is on |
| `dry_run` | `AZAZEL_DEFENSE_DRY_RUN` is off |
| `advisory_level` | `AZAZEL_DEFENSE_ENFORCE_LEVEL` is not `advisory` |
| `high_impact_auto_disabled` | `AZAZEL_DEFENSE_ALLOW_HIGH_IMPACT_AUTO` is on |
| `redirect_policy_not_enforcing` | enforcement is on |

Each is exercised on its own by a test. **A check nothing can make fail is a
check that is always green, which is indistinguishable from a check that is
not there.**

## 6. Observe-only, by declaration and by default

The manifest's `posture` declares `observe_only: true` and all of
`enforcement`, `redirect`, `external_device_change` and
`network_configuration_change` false. `startup.observe_only_env` ships the
environment that makes it so, so a consumer can check the posture it is being
asked to run rather than trusting that a default stayed a default.

The package **starts nothing**. It declares how a supervisor should start the
payload; bringing it up is the consumer's service manager's job.

### Per-event stdout

Each processed event is also printed to stdout, which a service manager keeps
in its journal. By default the whole event is printed, including addresses,
the target and the planned commands. `AZAZEL_EVENT_STDOUT=summary` prints the
decision, the posture and the enforcement outcome without them, and `off`
prints nothing per event (#429). The setting changes no decision, no socket
forward and no JSONL record, and the health contract does not read it.

### Forward counts (#432)

Events go to the receiver on `AZAZEL_AI_SOCKET` (for Nexus, its intake) from a
separate thread behind a bounded queue of 1024 lines (#431), so the detection
loop never waits on the receiver. Lines it cannot hand over are counted:
`dropped` when the queue was full, `failed` when connect or write failed, and
`sent` for lines written. A count on stderr alone is not enough, because a
service manager's journal rate limit suppresses stderr under exactly the load
that drops lines.

So the core also sends the counts to the same socket, as one closed-shape line
on its own connection, through the same queue:

```json
{"schema":"azazel-edge/forward-stats/v1","dropped":0,"failed":0,"sent":2,"since":1790000000}
```

The counts are cumulative for this process; `since` is its start in epoch
seconds, so a receiver can tell a restart. One report is sent at start, then
the loop considers one every 10 s and queues it only when the counts differ
from the last report the receiver took, and at least every 5 minutes. The
counts are read when the forwarding thread reaches the report, so it covers
every event queued before it. A report that cannot be queued or delivered is
not counted and changes nothing else; the next one carries the same totals.
At most one waits in the queue. With `AZAZEL_FORWARD_AI=false` nothing is
sent. The report changes no decision, no stdout line and no JSONL record, and
nothing comes back on the socket. Edge's own AI agent on the default socket
keeps the counts as `core_forward_*` metrics and never treats the line as an
event.

## 6b. The contract Nexus pins

Azazel-Nexus verifies this package **without importing the packager**. The two
repositories build and test separately, and a consumer that needed the
producer's source in its own CI would be sharing an implementation rather than
verifying a contract.

So the shape is exported to `packaging/nexus-core/contract/`, three small JSON
documents that both repositories commit:

| file | what it fixes |
| --- | --- |
| `pin.json` | package name, version, one entry per CPU (`architectures`: the artifact and manifest filenames and the ELF identity of that CPU's binary), both contract strings, `signed: false`, and what a consumer must do (contract `azazel-edge-core/nexus-pin/v2`) |
| `manifest-schema.json` | every field of the manifest, as sorted dotted paths |
| `health-schema.json` | every field of the health report, the posture check names, the healthy and unhealthy status words, and the four conditions |

**They carry no digest and no timestamp.** That is what lets them stay
byte-identical across rebuilds -- a contract that changed every time the
binary was recompiled would be re-approved so often that nobody would read the
diff. A change to one of these files always means the contract changed.

Both schemas are **derived, not restated**: the manifest schema from
`manifest_document`, the health schema by running the binary. A hand-written
schema is a second description of the same thing, and the first time the two
disagree it is the consumer that breaks, believing it verified something.

The health schema is derived from **two** runs -- the observe-only default and
one with enforcement enabled -- because the unhealthy branch has to be
observed rather than asserted. Regeneration refuses if enforcement does not
produce an unhealthy report and a non-zero exit, if the two reports differ in
shape, or if the built binary disagrees with the tree's version.

```sh
python3 packaging/nexus-core/nexus_core_package.py --emit-contract
```

`tests/test_nexus_contract_export.py` regenerates into a temporary directory
and asserts the committed files are byte-identical, so a field added to the
manifest cannot reach a package without also reaching the contract.

## 7. Building it, one package per CPU

```sh
cargo fetch --locked --manifest-path rust/azazel-edge-core/Cargo.toml
cargo build --release --locked --manifest-path rust/azazel-edge-core/Cargo.toml
python3 packaging/nexus-core/nexus_core_package.py --architecture "$(uname -m)" --out dist/nexus-core
```

`--architecture` (`x86_64` or `aarch64`, the Linux `uname -m` spelling the
Nexus pin uses) is required. It is a request, not a label: before the binary
is run, its ELF header is read -- class (`ELFCLASS64`), byte order
(`ELFDATA2LSB`) and `e_machine` (`EM_X86_64` 62, `EM_AARCH64` 183) -- and the
package is refused unless the header is the one listed for that CPU. A 32-bit
or big-endian build, another machine, a relocatable object or a file that is
not ELF is refused too. The manifest records the CPU (`architecture`) and the
header that was read (`elf`), and the artifact and manifest are named for that
CPU:

| CPU | artifact | manifest `elf.machine` |
| --- | --- | --- |
| x86_64 | `azazel-edge-core-<version>-x86_64.tar.gz` | `EM_X86_64` |
| aarch64 | `azazel-edge-core-<version>-aarch64.tar.gz` | `EM_AARCH64` |

Before this, the packager wrote `x86_64` into every manifest whatever the
binary was. The Nexus VM acceptance record of 2026-10-29 (Azazel-Nexus
`docs/evidence/vm-integration-vm-arm64-2026-10-29.md`, deviation D1) had to
record an aarch64 build carried under the x86_64 name; that package can no
longer be built.

**The packager runs the binary** (`--version`, and `--health` for the
contract), so a package is made on the CPU it is for, or under an emulator.
It does not cross-package. CI (`nexus-core-package`) builds and packages
natively on an x86_64 runner (`ubuntu-24.04`) and an arm64 runner
(`ubuntu-24.04-arm`, available to public repositories); on each it requires
the packager and contract tests to run with the release binary present and
the other CPU's name to be refused. CI uploads nothing: a runner build is not
a released artifact.

### Distributing the package and notices

Build the release from a reviewed commit with the native Rust toolchain.
`--release-out` snapshots Git HEAD and compiles the exact committed source in
a fresh directory. A local prebuilt binary and uncommitted changes are
outside that input. The release mode checks the original registry archives
against the committed lock, builds a private Cargo directory source, and
compiles offline. The caller's `CARGO_HOME` (or `~/.cargo`) locates the
original archives. Cargo itself uses an empty private home and never reads
the caller's Cargo home configuration or extracted source cache. The
packager refuses `.cargo/config` and `.cargo/config.toml` in the snapshot's
invocation directory or in any ancestor, including the scratch parent
selected by Python (which can come from `TMPDIR`).

The build subprocess drops inherited `CARGO_*`, `RUSTC`, `RUSTC_WRAPPER`,
`RUSTC_WORKSPACE_WRAPPER` and `RUSTFLAGS` settings, then sets its own Cargo
home, output directory, compiler command, empty wrappers and remap flag.
The flag maps the private build directory to a stable source path. Other
settings are inherited, including `PATH`, Rustup toolchain selection,
`RUSTC_BOOTSTRAP`, native compiler/linker variables such as `CC`, `CFLAGS`,
`LDFLAGS` and their target variants, and library search settings. Git,
packaging, binary checks and Rust notice discovery also use the host
environment. Use a reviewed host image with recorded native toolchain,
linker, system libraries and environment. Install the rustc component
that provides the standard-library copyright and license files. The
rebuild comparison holds those inputs fixed and varies the scratch
directory and ignored overrides.

```sh
cargo fetch --locked --manifest-path rust/azazel-edge-core/Cargo.toml
python3 packaging/nexus-core/nexus_core_package.py \
  --gateway-observation --architecture "$(uname -m)" --release-out dist/nexus-core-release
```

Each output directory holds the first
`azazel-edge-core-<version>-<arch>.release.tar.gz` published for that version
and architecture. A same-filesystem hard link publishes the completed
wrapper atomically and exclusively. Concurrent identical builds can both
succeed. A retry with identical bytes returns the existing path. A build
with a different source revision, gateway setting or payload is refused
if it produces different wrapper bytes. Use a separate output directory to
evaluate an alternate candidate for the same version and architecture.
The wrapper contains
the strict Nexus payload and v2 manifest, the license companion and the
SHA-256 checksum list. The legacy prebuilt command in §7 continues to emit
its three original files to its own directory. Publish the outer release
only through the approved release channel and record its SHA-256 in the
authenticated distribution manifest.

The companion copies Edge's license, the original notice texts from each
checksum-verified Cargo lock package, and the active rustc component's
standard-library notices. `NOTICE.json` binds the source commit, lock,
toolchain version, architecture and notice files to the exact payload digest.
Platform libraries and OS packages are reviewed with the platform distribution.

For Nexus acquisition, take the outer SHA-256 from the approved distribution
manifest. Run the safe acquisition command on Linux with a fresh destination
in an existing directory.

```sh
python3 packaging/nexus-core/nexus_core_acquire.py \
  "$edge_release" "$approved_edge_release_sha256" /path/to/new-edge-acquisition
```

The command verifies the pinned outer digest before reading the archive,
requires the precise file set and compares each member hash. It stages the
strict payload and v2 manifest in `edge-slot/` alongside the notice companion
and checksums, then publishes that full directory in one atomic operation.
An existing destination is refused. Put the approved detached signature
in `edge-slot/` when required, and pass that directory to Nexus's
`tools/build_offline_bundle.py --edge-package`. The current Nexus slot
ingests the strict payload files. Convey the original Edge handoff archive
beside the resulting Nexus offline archive so the recipient receives the
corresponding notices. In the authenticated distribution manifest, record
one selection for the target that names the outer Edge wrapper SHA-256,
the exact Edge payload digest accepted by Nexus, and the resulting Nexus
offline archive SHA-256. The pinned wrapper covers the v2 manifest, payload
and notices. The v2 manifest and `NOTICE.json` both name the payload digest
for that selection. Nexus independently checks the strict slot against
its reviewed digest and applies its issuer-signature policy. A fresh
locked-build payload with a changed digest remains refused by the existing
Nexus pins. An alternate candidate requires a separately approved digest,
the corresponding issuer signature where required, and applicable
qualification before distribution.
[Nexus offline runbook](https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/hil-runbooks/offline-install.md)

### A local build that reproduces bit for bit

The Debian 13 target, in a fixed Rust image, on each CPU natively (on Apple
Silicon: colima for aarch64, a colima profile with Rosetta for x86_64; under
Rosetta the x86_64 compiler is translated, the output is ordinary x86_64
code):

```sh
# Use the reviewed Debian 13 Rust image that includes the standard-library
# notice set, resolved by the image index digest for the target CPU.
# Make the reviewed Git checkout available and record the index and platform digests.
cargo fetch --locked --manifest-path rust/azazel-edge-core/Cargo.toml
python3 packaging/nexus-core/nexus_core_package.py --architecture "$(uname -m)" --release-out /out
```

An earlier payload-only build using
`rust@sha256:09027f873d45b8ecd1dc86f1fa13b7a62b875c961f017a0e331267b350430137`
(rustc 1.99.1 on Debian Trixie) produced byte-identical binaries on each CPU
(three aarch64 runs, two x86_64 runs). That result covers the recorded inputs
and build environment. A change to the core source,
`config/redirect_policy.yaml`, `Cargo.lock` or build image can change the
payload digest.

### What is checked is what is packaged

Each payload file is read **once**. The ELF check, the `--version` run, each
component's digest and size, and the archive member all come from those
bytes; the binary is run from a private 0700 copy of them, never from the
build tree. A binary replaced in the tree after the check therefore cannot
end up in the archive under the check made on its predecessor
(`tests/test_nexus_core_package_v1.py`
`test_a_binary_replaced_after_the_check_is_not_what_gets_packaged`).

### The manifest contract is `package-manifest/v2`

Bumped with the per-CPU names, not only extended. A consumer that predates
them compares a fixed `x86_64` name and never looks at the host or the
binary; on an aarch64 host it would accept a correct x86_64 package. Such a
consumer checks the manifest contract first, so it refuses every v2 package
instead. **Roll out the CPU-checking Nexus first** (it reads v2, and the v1
packages already installed, whose binaries it checks itself); then this
packager's packages. In the other order the old Nexus refuses the new
packages, which is a gap in Edge readiness and not a wrong acceptance.

Nothing under `installer/`, `security/` or `systemd/` is read or written.

After changing anything the manifest or the health report carries, regenerate the contract (§6b) in the same commit.

## 8. What this does not establish

- **That the payload runs correctly on target hardware.** It builds and
  self-checks; that is all.
- **That the digest is authentic.** §3.
- **`edge-baseline-ready`.** §2.
- **Anything about a real network.** The package configures none, and nothing
  here was exercised against one.
