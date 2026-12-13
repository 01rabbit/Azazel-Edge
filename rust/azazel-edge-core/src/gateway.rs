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
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

const ACQUISITION: &str = "/run/azazel-gateway-observation/source/acquisition.json";
const SOURCE_ROOT: &str = "/run/azazel-edge-gateway-source";
const STARTED: &str = "/run/azazel-gateway-source-proof/started";
const ACQUISITION_SCHEMA: &str = "azazel-edge/acquisition/v1";
const CAPTURE_SCHEMA: &str = "azazel-edge/gateway-capture/v1";
const EVE_LIMIT: u64 = 64 * 1024 * 1024;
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

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema: String,
    acquisition: Acquisition,
    dev: u64,
    ino: u64,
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
    capture: Capture,
    evidence: PathBuf,
    pub eve: PathBuf,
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
        let source = Self {
            capture,
            evidence,
            eve: directory.join("eve.json"),
        };
        let file = source.current_file()?;
        LIVE_SOURCE
            .set((source, serde_json::to_value(acquisition)?))
            .map_err(|_| refused("gateway acquisition already set"))?;
        Ok((&LIVE_SOURCE.get().expect("set gateway source").0, file))
    }

    fn verify_evidence(&self) -> io::Result<()> {
        if Acquisition::read(Path::new(ACQUISITION))? != self.capture.acquisition
            || read_record::<Capture>(&self.evidence)? != self.capture
            || !ready_lock_matches(&self.capture.acquisition.epoch)?
        {
            return Err(refused("gateway capture evidence withdrawn"));
        }
        Ok(())
    }

    pub fn current_file(&self) -> io::Result<File> {
        self.verify_evidence()?;
        let file = open_regular(&self.eve)?;
        let metadata = file.metadata()?;
        if (metadata.dev(), metadata.ino()) != (self.capture.dev, self.capture.ino)
            || metadata.len() >= EVE_LIMIT
        {
            return Err(refused("gateway capture file changed or exceeds its bound"));
        }
        Ok(file)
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

fn child_captures(pid: u32, ifindex: u32, dev: u64, ino: u64) -> io::Result<bool> {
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
            source_file |= metadata.is_file() && (metadata.dev(), metadata.ino()) == (dev, ino);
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

fn supervise(child: &mut Child, directory: &Path, capture: Capture) -> io::Result<()> {
    let evidence = directory.join("capture.json");
    let startup_deadline = Instant::now() + Duration::from_secs(20);
    let mut ready = None;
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
        let bound = child_captures(
            child.id(),
            capture.acquisition.ifindex,
            capture.dev,
            capture.ino,
        )?;
        if ready.is_some() {
            if !bound {
                return Err(refused("gateway child lost its capture binding"));
            }
        } else {
            if bound {
                let staging = directory.join("capture.pending");
                write_new(&staging, &serde_json::to_vec(&capture)?)?;
                fs::rename(staging, &evidence)?;
                ready = Some(ReadyProof::publish(&capture.acquisition.epoch)?);
                notify_ready()?;
            } else if Instant::now() >= startup_deadline {
                return Err(refused("gateway capture readiness deadline expired"));
            }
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
        dev: metadata.dev(),
        ino: metadata.ino(),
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
}
