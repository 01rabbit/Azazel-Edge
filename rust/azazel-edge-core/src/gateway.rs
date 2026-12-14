//! One admitted gateway capture epoch. Legacy acquisition is independent.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::raw::{c_int, c_long, c_short};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const ACQUISITION: &str = "/run/azazel-gateway-observation/source/acquisition.json";
const SOURCE_ROOT: &str = "/run/azazel-edge-gateway-source";
const STARTED: &str = "/run/azazel-gateway-source-proof/started";
const ACQUISITION_SCHEMA: &str = "azazel-edge/acquisition/v1";
const CAPTURE_SCHEMA: &str = "azazel-edge/gateway-capture/v2";
/// Hard bound on the live segment. Rotation starts well below it, so the
/// bound only stops a capture whose rotation failed to take hold.
const EVE_LIMIT: u64 = 64 * 1024 * 1024;
const ROTATE_AT: u64 = 32 * 1024 * 1024;
/// Suricata reopens its EVE file at its next write after SIGHUP. Stats are
/// written every 30 s, so a healthy child switches well within this.
const ROTATION_DEADLINE: Duration = Duration::from_secs(90);
const SIGHUP: c_int = 1;
const RECORD_LIMIT: u64 = 2048;
const O_NONBLOCK: i32 = 0o4000;
static LIVE_SOURCE: OnceLock<(Source, Value)> = OnceLock::new();

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Acquisition {
    schema: String,
    route: String,
    epoch: String,
    ifindex: u32,
    interface: String,
}

impl Acquisition {
    fn read(path: &Path) -> io::Result<Self> {
        let proof: Self = read_record(path)?;
        if proof.schema != ACQUISITION_SCHEMA
            || proof.route != "gateway"
            || proof.interface != "br0"
            || proof.ifindex == 0
            || !uuid(&proof.epoch)
        {
            return Err(refused("invalid gateway acquisition"));
        }
        Ok(proof)
    }

    fn check_bridge(&self) -> io::Result<()> {
        let bridge = Path::new("/sys/class/net/br0");
        let index = fs::read_to_string(bridge.join("ifindex"))?
            .trim()
            .parse::<u32>()
            .ok();
        if index != Some(self.ifindex) || !bridge.join("bridge").is_dir() {
            return Err(refused("admitted gateway bridge unavailable"));
        }
        Ok(())
    }
}

fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.as_bytes().iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
            }
        })
        && value.bytes().any(|byte| byte != b'0' && byte != b'-')
}

/// A finished EVE segment: renamed aside, no longer held by Suricata, and of
/// a fixed length the consumer drains before it moves to the next segment.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    segment: u64,
    dev: u64,
    ino: u64,
    len: u64,
}

/// The source's published capture evidence. `dev`/`ino` name the live
/// segment at `eve.json`. While `rotating` is set the live segment is being
/// renamed to its sealed name and the next one has not been taken up yet.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema: String,
    acquisition: Acquisition,
    segment: u64,
    dev: u64,
    ino: u64,
    rotating: bool,
    previous: Option<Sealed>,
}

impl Capture {
    /// Whether `next` is this evidence, its rotation announcement, or the
    /// single sealed successor of this segment. Any other change, including an
    /// unannounced file swap, is a withdrawal.
    fn admits(&self, next: &Capture) -> bool {
        if next.schema != CAPTURE_SCHEMA || next.acquisition != self.acquisition {
            return false;
        }
        if next == self {
            return true;
        }
        let same_segment = (next.segment, next.dev, next.ino, next.previous)
            == (self.segment, self.dev, self.ino, self.previous);
        if same_segment && next.rotating && !self.rotating {
            return true;
        }
        self.segment.checked_add(1) == Some(next.segment)
            && !next.rotating
            && (next.dev, next.ino) != (self.dev, self.ino)
            && next.previous.is_some_and(|sealed| {
                (sealed.segment, sealed.dev, sealed.ino) == (self.segment, self.dev, self.ino)
            })
    }
}

fn sealed_path(directory: &Path, segment: u64) -> PathBuf {
    directory.join(format!("eve-{segment}.json"))
}

fn publish_capture(directory: &Path, capture: &Capture) -> io::Result<()> {
    let staging = directory.join("capture.pending");
    write_new(&staging, &serde_json::to_vec(capture)?)?;
    fs::rename(staging, directory.join("capture.json"))
}

fn refused(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn open_regular(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(crate::release::O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o022 != 0 {
        return Err(refused("gateway source file is not protected"));
    }
    Ok(file)
}

fn read_record<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    let mut raw = Vec::new();
    open_regular(path)?
        .take(RECORD_LIMIT + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > RECORD_LIMIT {
        return Err(refused("gateway evidence exceeds its bound"));
    }
    serde_json::from_slice(&raw).map_err(|_| refused("invalid gateway evidence"))
}

fn write_new(path: &Path, content: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o640)
        .open(path)?;
    file.write_all(content)
}

pub struct Source {
    capture: Mutex<Capture>,
    directory: PathBuf,
    evidence: PathBuf,
    pub eve: PathBuf,
}

/// What the consumer reads next, as the source's evidence describes it.
pub enum Step {
    /// Read `eve.json`; it is the bound live segment.
    Current,
    /// The source is rotating. Keep reading the bound file under its sealed
    /// name once it has one, otherwise under `eve.json`; neither may be a
    /// different file.
    Rotating { sealed: PathBuf },
    /// The bound file is sealed at `len` bytes under `sealed`. Drain it, then
    /// follow the next segment, already open as `next`.
    Sealed {
        sealed: PathBuf,
        len: u64,
        next: File,
    },
}

impl Source {
    pub fn connect() -> io::Result<(&'static Self, File)> {
        let acquisition = Acquisition::read(Path::new(ACQUISITION))?;
        let directory = Path::new(SOURCE_ROOT).join(&acquisition.epoch);
        let evidence = directory.join("capture.json");
        let capture: Capture = read_record(&evidence)?;
        if capture.schema != CAPTURE_SCHEMA || capture.acquisition != acquisition {
            return Err(refused("gateway capture is outside the admitted epoch"));
        }
        if capture.rotating {
            return Err(refused("gateway capture is rotating"));
        }
        let source = Self {
            capture: Mutex::new(capture),
            eve: directory.join("eve.json"),
            directory,
            evidence,
        };
        let file = source.current_file()?;
        LIVE_SOURCE
            .set((source, serde_json::to_value(acquisition)?))
            .map_err(|_| refused("gateway acquisition already set"))?;
        Ok((&LIVE_SOURCE.get().expect("set gateway source").0, file))
    }

    fn accepted(&self) -> Capture {
        self.capture
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn published(&self) -> io::Result<Capture> {
        let capture = self.accepted();
        let next: Capture = read_record(&self.evidence)?;
        if Acquisition::read(Path::new(ACQUISITION))? != capture.acquisition
            || !capture.admits(&next)
            || !ready_lock_matches(&capture.acquisition.epoch)?
        {
            return Err(refused("gateway capture evidence withdrawn"));
        }
        Ok(next)
    }

    fn verify_evidence(&self) -> io::Result<()> {
        self.published().map(|_| ())
    }

    fn live_file(&self, capture: &Capture) -> io::Result<File> {
        let file = open_regular(&self.eve)?;
        let metadata = file.metadata()?;
        if (metadata.dev(), metadata.ino()) != (capture.dev, capture.ino)
            || metadata.len() >= EVE_LIMIT
        {
            return Err(refused("gateway capture file changed or exceeds its bound"));
        }
        Ok(file)
    }

    pub fn current_file(&self) -> io::Result<File> {
        let next = self.published()?;
        let capture = self.accepted();
        if next != capture {
            return Err(refused("gateway capture is rotating"));
        }
        self.live_file(&capture)
    }

    /// Accept the source's current evidence and say what to read. Only the
    /// consumer's loop calls this; it is the one place the accepted segment
    /// advances.
    pub fn step(&self) -> io::Result<Step> {
        let next = self.published()?;
        let capture = self.accepted();
        let step = if next.segment != capture.segment {
            let sealed = next
                .previous
                .ok_or_else(|| refused("gateway successor names no sealed segment"))?;
            Step::Sealed {
                sealed: sealed_path(&self.directory, sealed.segment),
                len: sealed.len,
                next: self.live_file(&next)?,
            }
        } else if next.rotating {
            Step::Rotating {
                sealed: sealed_path(&self.directory, next.segment),
            }
        } else {
            self.live_file(&next)?;
            Step::Current
        };
        *self
            .capture
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = next;
        Ok(step)
    }
}

pub fn tag(value: &mut Value) {
    if let Some((_, provenance)) = LIVE_SOURCE.get() {
        value["acquisition"] = provenance.clone();
    }
}

pub fn may_forward() -> bool {
    LIVE_SOURCE
        .get()
        .is_none_or(|(source, _)| source.verify_evidence().is_ok())
}

fn capture_argv(directory: &Path, log: File) -> io::Result<Command> {
    let mut command = Command::new("/usr/bin/suricata");
    command
        .current_dir(directory)
        .args([
            "--af-packet=br0",
            "--init-errors-fatal",
            "-c",
            "suricata.yaml",
            "-S",
            "azazel-lite.rules",
            "-l",
            ".",
        ])
        .env_remove("NOTIFY_SOCKET")
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    Ok(command)
}

fn socket_inodes(text: &str, ifindex: u32) -> Vec<u64> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() != 9 || fields[4].parse::<u32>().ok()? != ifindex {
                return None;
            }
            fields[8].parse().ok()
        })
        .collect()
}

/// The identities of the regular files the child holds open.
fn child_files(pid: u32) -> io::Result<Vec<(u64, u64)>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
        if let Ok(metadata) = fs::metadata(entry?.path()) {
            if metadata.is_file() {
                files.push((metadata.dev(), metadata.ino()));
            }
        }
    }
    Ok(files)
}

/// Whether the child owns a packet socket on the admitted interface and holds
/// one of `files` open.
fn child_captures(pid: u32, ifindex: u32, files: &[(u64, u64)]) -> io::Result<bool> {
    let sockets = socket_inodes(&fs::read_to_string("/proc/net/packet")?, ifindex);
    let mut interface = false;
    let mut source_file = false;
    for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
        let path = entry?.path();
        if let Ok(target) = fs::read_link(&path) {
            if let Some(inode) = target.to_str().and_then(|text| {
                text.strip_prefix("socket:[")?
                    .strip_suffix(']')?
                    .parse::<u64>()
                    .ok()
            }) {
                interface |= sockets.contains(&inode);
            }
        }
        if let Ok(metadata) = fs::metadata(&path) {
            source_file |= metadata.is_file() && files.contains(&(metadata.dev(), metadata.ino()));
        }
    }
    Ok(interface && source_file)
}

pub fn notify_ready() -> io::Result<()> {
    let path = std::env::var_os("NOTIFY_SOCKET").ok_or_else(|| refused("missing notifier"))?;
    use std::os::unix::ffi::OsStrExt;
    let address = if let Some(name) = path.as_bytes().strip_prefix(b"@") {
        SocketAddr::from_abstract_name(name)?
    } else {
        SocketAddr::from_pathname(path)?
    };
    let socket = UnixDatagram::unbound()?;
    socket.send_to_addr(b"READY=1", &address)?;
    Ok(())
}

struct ReadyProof {
    file: Option<File>,
}

// Linux x86-64 and AArch64 share this native POSIX lock layout.
#[repr(C)]
struct PosixLock {
    kind: c_short,
    whence: c_short,
    start: c_long,
    length: c_long,
    pid: c_int,
}

const F_GETLK: c_int = 5;
const F_SETLK: c_int = 6;
const F_WRLCK: c_short = 1;

fn ready_lock(file: &File, command: c_int) -> io::Result<PosixLock> {
    extern "C" {
        fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
    }
    let mut lock = PosixLock {
        kind: F_WRLCK,
        whence: 0,
        start: 0,
        length: 1,
        pid: 0,
    };
    if unsafe { fcntl(file.as_raw_fd(), command, &mut lock as *mut PosixLock) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(lock)
}

fn ready_lock_matches(epoch: &str) -> io::Result<bool> {
    let mut text = String::new();
    let mut file = open_regular(Path::new(STARTED))?;
    (&mut file)
        .take(RECORD_LIMIT + 1)
        .read_to_string(&mut text)?;
    let lock = ready_lock(&file, F_GETLK)?;
    Ok(lock.kind == F_WRLCK && lock.pid > 0 && text == format!("{} {epoch}\n", lock.pid))
}

impl ReadyProof {
    fn publish(epoch: &str) -> io::Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(STARTED)?;
        let mut proof = Self { file: Some(file) };
        let file = proof.file.as_mut().expect("owned live-proof file");
        ready_lock(file, F_SETLK)?;
        writeln!(file, "{} {epoch}", std::process::id())?;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        Ok(proof)
    }
}

impl Drop for ReadyProof {
    fn drop(&mut self) {
        // Release the lock before deleting the pathname so already-open
        // intake readers observe withdrawal too. A crash also releases it.
        drop(self.file.take());
        let _ = fs::remove_file(STARTED);
    }
}

/// A rotation the source has started and Suricata has not yet taken up.
struct Rotation {
    // Pin the inode until the sealed pathname has been verified.
    old_file: File,
    started: Instant,
}

impl Rotation {
    fn identity(&self) -> io::Result<(u64, u64)> {
        let metadata = self.old_file.metadata()?;
        Ok((metadata.dev(), metadata.ino()))
    }
}

/// Announce the rotation, move the live segment to its sealed name and put
/// a fresh, source-owned `eve.json` in its place. Suricata keeps writing the
/// old file until `reopen` makes it open `eve.json` again. Only the segment
/// before this one is removed: one sealed segment is kept for the consumer.
fn begin_rotation(
    directory: &Path,
    capture: &mut Capture,
    reopen: impl FnOnce() -> io::Result<()>,
    now: Instant,
) -> io::Result<Rotation> {
    capture.rotating = true;
    publish_capture(directory, capture)?;
    if let Some(previous) = capture.previous {
        match fs::remove_file(sealed_path(directory, previous.segment)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    let sealed = sealed_path(directory, capture.segment);
    if fs::symlink_metadata(&sealed).is_ok() {
        return Err(refused("gateway sealed segment already exists"));
    }
    let eve = directory.join("eve.json");
    let old_file = open_regular(&eve)?;
    let metadata = old_file.metadata()?;
    if (metadata.dev(), metadata.ino()) != (capture.dev, capture.ino) {
        return Err(refused("gateway live segment changed"));
    }
    fs::rename(&eve, &sealed)?;
    write_new(&eve, &[])?;
    let next = open_regular(&eve)?.metadata()?;
    let rotation = Rotation {
        old_file,
        started: now,
    };
    (capture.dev, capture.ino) = (next.dev(), next.ino());
    reopen()?;
    Ok(rotation)
}

/// Seal the old segment once the child holds only the new one, and publish
/// the successor evidence. `Ok(false)` means not yet; a rotation that does not
/// take hold by the deadline stops the capture.
fn finish_rotation(
    directory: &Path,
    capture: &mut Capture,
    rotation: &Rotation,
    held: &[(u64, u64)],
    now: Instant,
) -> io::Result<bool> {
    let old = rotation.identity()?;
    if !held.contains(&(capture.dev, capture.ino)) || held.contains(&old) {
        if now.saturating_duration_since(rotation.started) >= ROTATION_DEADLINE {
            return Err(refused("gateway EVE rotation was not taken up"));
        }
        return Ok(false);
    }
    let sealed = open_regular(&sealed_path(directory, capture.segment))?.metadata()?;
    if (sealed.dev(), sealed.ino()) != old {
        return Err(refused("gateway sealed segment changed"));
    }
    capture.previous = Some(Sealed {
        segment: capture.segment,
        dev: old.0,
        ino: old.1,
        len: sealed.len(),
    });
    capture.segment = capture
        .segment
        .checked_add(1)
        .ok_or_else(|| refused("gateway segment counter exhausted"))?;
    capture.rotating = false;
    publish_capture(directory, capture)?;
    Ok(true)
}

fn signal_reopen(child: &Child) -> io::Result<()> {
    extern "C" {
        fn kill(pid: c_int, signal: c_int) -> c_int;
    }
    // Ownership is held by Child and PID reuse cannot precede our wait.
    if unsafe { kill(child.id() as c_int, SIGHUP) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn supervise(child: &mut Child, directory: &Path, mut capture: Capture) -> io::Result<()> {
    let startup_deadline = Instant::now() + Duration::from_secs(20);
    let mut ready = None;
    let mut rotation: Option<Rotation> = None;
    while !crate::stop_signal::requested() {
        if child.try_wait()?.is_some() {
            return Err(refused("gateway source exited"));
        }
        if Acquisition::read(Path::new(ACQUISITION))? != capture.acquisition {
            return Err(refused("gateway acquisition withdrawn"));
        }
        capture.acquisition.check_bridge()?;
        let metadata = open_regular(&directory.join("eve.json"))?.metadata()?;
        if (metadata.dev(), metadata.ino()) != (capture.dev, capture.ino)
            || metadata.len() >= EVE_LIMIT
        {
            return Err(refused("gateway EVE changed or reached its bound"));
        }
        let mut files = vec![(capture.dev, capture.ino)];
        if let Some(pending) = &rotation {
            files.push(pending.identity()?);
        }
        let bound = child_captures(child.id(), capture.acquisition.ifindex, &files)?;
        if ready.is_some() {
            if !bound {
                return Err(refused("gateway child lost its capture binding"));
            }
            if let Some(pending) = &rotation {
                let held = child_files(child.id())?;
                if finish_rotation(directory, &mut capture, pending, &held, Instant::now())? {
                    rotation = None;
                }
            } else if metadata.len() >= ROTATE_AT {
                rotation = Some(begin_rotation(
                    directory,
                    &mut capture,
                    || signal_reopen(child),
                    Instant::now(),
                )?);
            }
        } else if bound {
            publish_capture(directory, &capture)?;
            ready = Some(ReadyProof::publish(&capture.acquisition.epoch)?);
            notify_ready()?;
        } else if Instant::now() >= startup_deadline {
            return Err(refused("gateway capture readiness deadline expired"));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

pub fn run_source() -> io::Result<()> {
    crate::stop_signal::install();
    let acquisition = Acquisition::read(Path::new(ACQUISITION))?;
    acquisition.check_bridge()?;
    let directory = Path::new(SOURCE_ROOT).join(&acquisition.epoch);
    fs::DirBuilder::new().mode(0o750).create(&directory)?;
    write_new(
        &directory.join("suricata.yaml"),
        include_bytes!("gateway-suricata.yaml"),
    )?;
    write_new(
        &directory.join("azazel-lite.rules"),
        include_bytes!("../../../security/suricata/azazel-lite.rules"),
    )?;
    let eve = directory.join("eve.json");
    write_new(&eve, &[])?;
    let metadata = open_regular(&eve)?.metadata()?;
    let capture = Capture {
        schema: CAPTURE_SCHEMA.into(),
        acquisition,
        segment: 0,
        dev: metadata.dev(),
        ino: metadata.ino(),
        rotating: false,
        previous: None,
    };
    let log = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o640)
        .open(directory.join("suricata.log"))?;
    let mut child = capture_argv(&directory, log)?.spawn()?;
    let result = supervise(&mut child, &directory, capture);
    // Withdraw the proof before stopping capture. The per-epoch files remain
    // private and a repeat with the same directory fails at create().
    let _ = fs::remove_file(directory.join("capture.json"));
    stop_child(&mut child);
    result
}

fn stop_child(child: &mut Child) {
    extern "C" {
        fn kill(pid: std::os::raw::c_int, signal: std::os::raw::c_int) -> std::os::raw::c_int;
    }
    if !matches!(child.try_wait(), Ok(Some(_))) {
        // Ownership is held by Child and PID reuse cannot precede our wait.
        unsafe { kill(child.id() as i32, 15) };
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
    }
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_is_a_single_canonical_path_component() {
        assert!(uuid("ab8e1490-ba7e-45cb-9796-e643d9034e70"));
        for invalid in [
            "../capture",
            "AB8E1490-ba7e-45cb-9796-e643d9034e70",
            "00000000-0000-0000-0000-000000000000",
            "ab8e1490_ba7e-45cb-9796-e643d9034e70",
        ] {
            assert!(!uuid(invalid));
        }
    }

    #[test]
    fn packet_socket_proof_selects_only_the_admitted_interface() {
        let table = "sk RefCnt Type Proto Iface R Rmem User Inode\n\
            0000000000000000 3 3 0003 12 1 0 999 4001\n\
            0000000000000000 3 3 0003 0 1 0 999 4002\n\
            0000000000000000 3 3 0003 9 1 0 999 4003\n";
        assert_eq!(socket_inodes(table, 12), [4001]);
        assert!(socket_inodes(table, 11).is_empty());
    }

    #[test]
    fn gateway_admission_rejects_legacy_route_or_unknown_fields() {
        let path = std::env::temp_dir().join(format!("edge-gateway-proof-{}", std::process::id()));
        let mut proof = serde_json::json!({
            "schema": ACQUISITION_SCHEMA, "route": "gateway",
            "epoch": "ab8e1490-ba7e-45cb-9796-e643d9034e70",
            "interface": "br0", "ifindex": 17
        });
        fs::write(&path, serde_json::to_vec(&proof).unwrap()).unwrap();
        assert_eq!(Acquisition::read(&path).unwrap().ifindex, 17);
        proof["route"] = "passive".into();
        fs::write(&path, serde_json::to_vec(&proof).unwrap()).unwrap();
        assert!(Acquisition::read(&path).is_err());
        proof["route"] = "gateway".into();
        proof["unexpected"] = true.into();
        fs::write(&path, serde_json::to_vec(&proof).unwrap()).unwrap();
        assert!(Acquisition::read(&path).is_err());
        fs::remove_file(path).unwrap();
    }
    fn acquisition() -> Acquisition {
        Acquisition {
            schema: ACQUISITION_SCHEMA.into(),
            route: "gateway".into(),
            epoch: "ab8e1490-ba7e-45cb-9796-e643d9034e70".into(),
            ifindex: 17,
            interface: "br0".into(),
        }
    }

    fn capture(segment: u64, ino: u64) -> Capture {
        Capture {
            schema: CAPTURE_SCHEMA.into(),
            acquisition: acquisition(),
            segment,
            dev: 1,
            ino,
            rotating: false,
            previous: None,
        }
    }

    fn sealed_successor(of: &Capture, ino: u64, len: u64) -> Capture {
        Capture {
            segment: of.segment + 1,
            ino,
            rotating: false,
            previous: Some(Sealed {
                segment: of.segment,
                dev: of.dev,
                ino: of.ino,
                len,
            }),
            ..of.clone()
        }
    }

    #[test]
    fn evidence_admits_only_an_announced_rotation_or_its_sealed_successor() {
        let live = capture(0, 10);
        assert!(live.admits(&live));
        let announced = Capture {
            rotating: true,
            ..live.clone()
        };
        assert!(live.admits(&announced));
        let next = sealed_successor(&live, 11, 4096);
        assert!(announced.admits(&next));
        assert!(live.admits(&next));
        assert!(next.admits(&next));

        let swapped = capture(0, 99);
        assert!(!live.admits(&swapped), "an unannounced file swap");
        let swapped_while_rotating = Capture {
            ino: 99,
            ..announced.clone()
        };
        assert!(!live.admits(&swapped_while_rotating));
        let skipped = sealed_successor(&next, 12, 1);
        assert!(!live.admits(&skipped), "a skipped segment");
        let same_file = sealed_successor(&live, 10, 1);
        assert!(!live.admits(&same_file), "a successor on the same file");
        let mut wrong_seal = next.clone();
        wrong_seal.previous.as_mut().unwrap().ino = 77;
        assert!(!live.admits(&wrong_seal), "a seal of another file");
        let mut moved = next.clone();
        moved.acquisition.ifindex = 18;
        assert!(!live.admits(&moved), "another acquisition");
        assert!(!next.admits(&live), "a step back");
        let mut v1 = live.clone();
        v1.schema = "azazel-edge/gateway-capture/v1".into();
        assert!(!live.admits(&v1));
    }

    fn rotation_dir(tag: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "edge-gateway-rotation-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::DirBuilder::new()
            .mode(0o750)
            .create(&directory)
            .unwrap();
        directory
    }

    fn identity(path: &Path) -> (u64, u64) {
        let metadata = fs::metadata(path).unwrap();
        (metadata.dev(), metadata.ino())
    }

    fn live_capture(directory: &Path) -> Capture {
        let eve = directory.join("eve.json");
        write_new(&eve, &[]).unwrap();
        let (dev, ino) = identity(&eve);
        Capture {
            dev,
            ino,
            ..capture(0, 0)
        }
    }

    #[test]
    fn rotation_seals_the_old_segment_once_the_writer_reopens() {
        let directory = rotation_dir("seal");
        let eve = directory.join("eve.json");
        let mut capture = live_capture(&directory);
        publish_capture(&directory, &capture).unwrap();
        let mut writer = OpenOptions::new().append(true).open(&eve).unwrap();
        writer.write_all(b"{\"n\":1}\n").unwrap();
        let before = capture.clone();
        let now = Instant::now();
        let mut reopened = false;
        let rotation = begin_rotation(
            &directory,
            &mut capture,
            || {
                reopened = true;
                Ok(())
            },
            now,
        )
        .unwrap();
        assert!(reopened);
        let announced: Capture = read_record(&directory.join("capture.json")).unwrap();
        assert!(announced.rotating && before.admits(&announced));
        assert_eq!((announced.dev, announced.ino), (before.dev, before.ino));
        assert_eq!(
            identity(&sealed_path(&directory, 0)),
            (before.dev, before.ino)
        );
        assert_eq!(identity(&eve), (capture.dev, capture.ino));

        // Suricata keeps the old file until its next write.
        writer.write_all(b"{\"n\":2}\n").unwrap();
        let held = [(before.dev, before.ino)];
        assert!(!finish_rotation(&directory, &mut capture, &rotation, &held, now).unwrap());
        let both = [(before.dev, before.ino), (capture.dev, capture.ino)];
        assert!(!finish_rotation(&directory, &mut capture, &rotation, &both, now).unwrap());
        drop(writer);
        let writer = OpenOptions::new().append(true).open(&eve).unwrap();
        let held = [identity(&eve)];
        assert!(finish_rotation(&directory, &mut capture, &rotation, &held, now).unwrap());
        let sealed: Capture = read_record(&directory.join("capture.json")).unwrap();
        assert_eq!(sealed, capture);
        assert!(announced.admits(&sealed) && before.admits(&sealed));
        let previous = sealed.previous.unwrap();
        assert_eq!((previous.segment, previous.len), (0, 16));
        assert_eq!(sealed.segment, 1);
        drop(writer);

        // The next rotation keeps one sealed segment: it removes eve-0.
        let rotation = begin_rotation(&directory, &mut capture, || Ok(()), now).unwrap();
        assert!(!sealed_path(&directory, 0).exists());
        assert!(sealed_path(&directory, 1).exists());
        let held = [identity(&eve)];
        assert!(finish_rotation(&directory, &mut capture, &rotation, &held, now).unwrap());
        assert_eq!(capture.segment, 2);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_rotation_that_does_not_take_hold_stops_the_capture() {
        let directory = rotation_dir("deadline");
        let mut capture = live_capture(&directory);
        let old = (capture.dev, capture.ino);
        let now = Instant::now();
        let rotation = begin_rotation(&directory, &mut capture, || Ok(()), now).unwrap();
        assert!(!finish_rotation(&directory, &mut capture, &rotation, &[old], now).unwrap());
        let late = now + ROTATION_DEADLINE;
        assert!(finish_rotation(&directory, &mut capture, &rotation, &[old], late).is_err());
        assert!(capture.rotating);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_failed_or_tampered_rotation_is_refused() {
        let directory = rotation_dir("refuse");
        let mut capture = live_capture(&directory);
        let failed = begin_rotation(
            &directory,
            &mut capture,
            || Err(io::Error::other("no child")),
            Instant::now(),
        );
        assert!(failed.is_err());

        let directory = rotation_dir("occupied");
        let mut capture = live_capture(&directory);
        fs::write(sealed_path(&directory, 0), b"planted").unwrap();
        assert!(begin_rotation(&directory, &mut capture, || Ok(()), Instant::now()).is_err());

        let directory = rotation_dir("swapped-seal");
        let mut capture = live_capture(&directory);
        let now = Instant::now();
        let rotation = begin_rotation(&directory, &mut capture, || Ok(()), now).unwrap();
        let sealed = sealed_path(&directory, 0);
        fs::remove_file(&sealed).unwrap();
        fs::write(&sealed, b"other").unwrap();
        let held = [(capture.dev, capture.ino)];
        assert!(finish_rotation(&directory, &mut capture, &rotation, &held, now).is_err());
        for tag in ["refuse", "occupied", "swapped-seal"] {
            let _ = fs::remove_dir_all(rotation_dir(tag));
        }
    }

    #[test]
    fn the_consumer_refuses_another_file_or_one_past_the_bound() {
        let directory = rotation_dir("consumer");
        let capture = live_capture(&directory);
        let source = Source {
            capture: Mutex::new(capture.clone()),
            evidence: directory.join("capture.json"),
            eve: directory.join("eve.json"),
            directory: directory.clone(),
        };
        assert!(source.live_file(&capture).is_ok());
        let other = Capture {
            ino: capture.ino + 1,
            ..capture.clone()
        };
        assert!(source.live_file(&other).is_err());
        OpenOptions::new()
            .write(true)
            .open(&source.eve)
            .unwrap()
            .set_len(EVE_LIMIT)
            .unwrap();
        assert!(source.live_file(&capture).is_err());
        fs::remove_dir_all(directory).unwrap();
    }
}
