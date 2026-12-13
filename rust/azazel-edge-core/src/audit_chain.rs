//! Append-only, hash-chained audit records in the format `P0AuditLogger` writes.
//!
//! One record per line. Each record carries `chain_prev` (the previous record's
//! `chain_hash`, empty for the first) and `chain_hash`, the SHA-256 of the
//! record without `chain_hash`, serialised exactly as Python's
//! `json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(',', ':'))`.
//! `P0AuditLogger.verify_chain` therefore verifies a file written here
//! unchanged; the format is not versioned separately and this module does not
//! change it.
//!
//! Records carry only strings, integers, booleans and null. A float would be
//! re-serialised by the Python verifier with Python's own float formatting and
//! could hash differently, so callers convert instants to integer nanoseconds.
//!
//! Every append is written with one `write` and then `fsync`ed before it
//! returns: a caller that appends a record and then acts may rely on the
//! record surviving a crash or power loss that happens during the act.

use serde_json::{Map, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// How much of the file's end is read to find the chain head.
const HEAD_WINDOW: u64 = 64 * 1024;

static APPEND_LOCK: Mutex<()> = Mutex::new(());
/// Chain files whose directory entry this process has fsynced. A directory
/// fsync that fails is retried on the next append rather than forgotten.
static DIR_SYNCED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

#[cfg(test)]
thread_local! {
    /// fsync(2) calls made on this thread (Linux; see `fsync_probe`).
    pub static SYNC_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    pub static FAIL_NEXT_DIR_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Counts real `fsync(2)` calls in the test binary. It interposes the libc
/// symbol that `File::sync_all` calls on Linux and forwards to the kernel, so
/// the count moves only when an fsync actually reaches the kernel: removing a
/// `sync_all` from the code under test removes its count.
#[cfg(all(test, target_os = "linux"))]
mod fsync_probe {
    use std::os::raw::{c_int, c_long};
    extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
    }
    #[cfg(target_arch = "x86_64")]
    const SYS_FSYNC: c_long = 74;
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    const SYS_FSYNC: c_long = 82;
    #[cfg(target_arch = "arm")]
    const SYS_FSYNC: c_long = 118;

    #[no_mangle]
    pub extern "C" fn fsync(fd: c_int) -> c_int {
        super::SYNC_CALLS.with(|c| c.set(c.get() + 1));
        // SAFETY: the raw fsync system call takes one integer argument.
        unsafe { syscall(SYS_FSYNC, fd as c_long) as c_int }
    }
}

fn sync_dir(dir: &File) -> io::Result<()> {
    #[cfg(test)]
    if FAIL_NEXT_DIR_SYNC.with(|c| c.replace(false)) {
        return Err(io::Error::other("injected directory fsync failure"));
    }
    dir.sync_all()
}

/// What `append` needs to know about the end of the file.
struct ChainHead {
    /// `chain_hash` of the last line, or empty (as `P0AuditLogger` reads it).
    prev: String,
    /// The file does not end in a newline: its last line is a torn write.
    torn_tail: bool,
}

/// The node's monotonic clock (`CLOCK_MONOTONIC`) in nanoseconds: the clock
/// Python's `time.monotonic_ns()` reads on the same host.
pub fn monotonic_ns() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        clock_ns(1)
    }
    #[cfg(target_os = "macos")]
    {
        clock_ns(6)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// `CLOCK_BOOTTIME` in nanoseconds (Linux only; `None` elsewhere): like
/// `CLOCK_MONOTONIC` it is never stepped by `settimeofday` or NTP, and unlike
/// it it keeps counting while the system is suspended. It restarts at every
/// boot, so an instant on it means something only together with `boot_id()`.
/// Python reads the same clock as `time.clock_gettime_ns(time.CLOCK_BOOTTIME)`.
pub fn boottime_ns() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        clock_ns(7)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn clock_ns(clock_id: std::os::raw::c_int) -> Option<u64> {
    use std::os::raw::{c_int, c_long};
    #[repr(C)]
    struct Timespec {
        tv_sec: c_long,
        tv_nsec: c_long,
    }
    extern "C" {
        fn clock_gettime(clock_id: c_int, tp: *mut Timespec) -> c_int;
    }
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime only writes the timespec it is given, which
    // lives on this stack frame for the whole call.
    let rc = unsafe { clock_gettime(clock_id, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return None;
    }
    (ts.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(ts.tv_nsec as u64))
}

pub fn process_cpu_ns() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        clock_ns(2)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}
pub fn thread_cpu_ns() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        clock_ns(3)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// The wall clock in nanoseconds since the Unix epoch.
pub fn wall_epoch_ns() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
}

/// This boot's identity, so a monotonic instant can be tied to the boot it
/// belongs to. Empty where the kernel does not expose one.
pub fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// `datetime.now(timezone.utc).isoformat(timespec='milliseconds')`.
pub fn iso_utc_millis(epoch_ns: i64) -> String {
    let ms_total = epoch_ns.div_euclid(1_000_000);
    let secs = ms_total.div_euclid(1000);
    let ms = ms_total.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}+00:00",
        y,
        m,
        d,
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60,
        ms
    )
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Python's `json.dumps(value, ensure_ascii=True, sort_keys=True,
/// separators=(',', ':'))` for values without floats.
pub fn canonical_json(value: &Value) -> Result<String, String> {
    if contains_float(value) {
        return Err("audit record must not carry floats".to_string());
    }
    // serde_json's Map is ordered by key (no preserve_order feature), and its
    // compact writer uses the same separators and short escapes as Python.
    let raw =
        serde_json::to_string(value).map_err(|e| format!("audit record serialize failed: {e}"))?;
    // Outside strings JSON is ASCII, so escaping every character Python's
    // ensure_ascii escapes and serde_json leaves raw is exact: DEL and
    // everything above it, as UTF-16 code units.
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if (ch as u32) < 0x7f {
            out.push(ch);
        } else {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{:04x}", unit));
            }
        }
    }
    Ok(out)
}

fn contains_float(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.is_f64(),
        Value::Array(items) => items.iter().any(contains_float),
        Value::Object(map) => map.values().any(contains_float),
        _ => false,
    }
}

/// The `chain_hash` of the last record, read the way
/// `P0AuditLogger._read_last_chain_hash` reads it: the last line, or empty
/// when the file is absent, empty, or ends in a line that does not parse.
fn read_chain_head(path: &Path) -> Result<ChainHead, String> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(ChainHead {
                prev: String::new(),
                torn_tail: false,
            })
        }
        Err(e) => return Err(format!("audit chain open failed: {e}")),
    };
    let len = file
        .metadata()
        .map_err(|e| format!("audit chain metadata failed: {e}"))?
        .len();
    let mut start = len.saturating_sub(HEAD_WINDOW);
    let mut buf = Vec::new();
    let mut torn_tail = None;
    loop {
        buf.clear();
        file.seek(SeekFrom::Start(start))
            .map_err(|e| format!("audit chain seek failed: {e}"))?;
        file.read_to_end(&mut buf)
            .map_err(|e| format!("audit chain read failed: {e}"))?;
        let torn_tail = *torn_tail.get_or_insert(!buf.is_empty() && buf.last() != Some(&b'\n'));
        let head = |prev: String| Ok(ChainHead { prev, torn_tail });
        let mut body: &[u8] = &buf;
        if body.last() == Some(&b'\n') {
            body = &body[..body.len() - 1];
        }
        match body.iter().rposition(|b| *b == b'\n') {
            Some(pos) => {
                body = &body[pos + 1..];
            }
            None if start > 0 => {
                start = 0;
                continue;
            }
            None => {}
        }
        if body.is_empty() {
            return head(String::new());
        }
        let last: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return head(String::new()),
        };
        return head(
            last.get("chain_hash")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        );
    }
}

/// Chain `fields` onto the file at `path`, write it, and `fsync` it before
/// returning. `fields` must not contain `chain_prev` or `chain_hash`. Returns
/// the record as written.
pub fn append(path: &Path, fields: Map<String, Value>) -> Result<Value, String> {
    if fields.contains_key("chain_prev") || fields.contains_key("chain_hash") {
        return Err("audit record must not set its own chain fields".to_string());
    }
    let _guard = APPEND_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let parent = path
        .parent()
        .ok_or_else(|| "audit chain path has no parent".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("audit chain mkdir failed: {e}"))?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("audit chain must be a regular non-symlink file".to_string());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("audit chain metadata failed: {e}")),
    }
    let head = read_chain_head(path)?;
    let mut record = fields;
    record.insert("chain_prev".to_string(), Value::String(head.prev));
    let unhashed = Value::Object(record.clone());
    let hash = sha256_hex(canonical_json(&unhashed)?.as_bytes());
    record.insert("chain_hash".to_string(), Value::String(hash));
    let written = Value::Object(record);
    // A torn last line (a write cut short by a crash) is closed first, so the
    // new record is a line of its own instead of being glued onto it. As in
    // P0AuditLogger, the torn line gives no chain head and the new record
    // starts from an empty chain_prev; verify_chain then fails at the torn line.
    let mut line = String::new();
    if head.torn_tail {
        line.push('\n');
    }
    line.push_str(&canonical_json(&written)?);
    line.push('\n');
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("audit chain open failed: {e}"))?;
    file.write_all(line.as_bytes())
        .map_err(|e| format!("audit chain write failed: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("audit chain fsync failed: {e}"))?;
    // The file is durable only once its directory entry is: fsync the
    // directory on this process's first append to the file, and again on
    // every later append until one succeeds.
    let mut dir_synced = DIR_SYNCED.lock().unwrap_or_else(|p| p.into_inner());
    if !dir_synced.iter().any(|p| p == path) {
        let dir = File::open(parent).map_err(|e| format!("audit chain dir open failed: {e}"))?;
        sync_dir(&dir).map_err(|e| format!("audit chain dir fsync failed: {e}"))?;
        dir_synced.push(path.to_path_buf());
    }
    Ok(written)
}

/// Bounded incremental SHA-256 (FIPS 180-4), no input-sized allocation.
#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffered: usize,
    bytes: u64,
}
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buffer: [0; 64],
            buffered: 0,
            bytes: 0,
        }
    }
    pub fn update(&mut self, mut data: &[u8]) -> Result<(), ()> {
        let bytes = self
            .bytes
            .checked_add(data.len() as u64)
            .filter(|n| *n <= u64::MAX / 8)
            .ok_or(())?;
        self.bytes = bytes;
        if self.buffered != 0 {
            let n = (64 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + n].copy_from_slice(&data[..n]);
            self.buffered += n;
            data = &data[n..];
            if self.buffered == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffered = 0;
            }
        }
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
        Ok(())
    }
    fn compress(&mut self, chunk: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = self.state;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3].wrapping_add(t1);
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1.wrapping_add(t2);
        }
        for (word, add) in self.state.iter_mut().zip(v) {
            *word = word.wrapping_add(add);
        }
    }
    pub fn hex(&self) -> String {
        let mut value = self.clone();
        let mut tail = [0u8; 128];
        tail[..self.buffered].copy_from_slice(&self.buffer[..self.buffered]);
        tail[self.buffered] = 0x80;
        let length = if self.buffered < 56 { 64 } else { 128 };
        tail[length - 8..length].copy_from_slice(&(self.bytes * 8).to_be_bytes());
        for block in tail[..length].chunks(64) {
            value.compress(block);
        }
        value.state.iter().map(|x| format!("{x:08x}")).collect()
    }
}
/// Existing one-shot API and digest values are preserved.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut value = Sha256::new();
    value.update(data).expect("SHA-256 length bound");
    value.hex()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "azazel-audit-chain-{}-{}-{}",
            name,
            std::process::id(),
            wall_epoch_ns().unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        dir.join("chain.jsonl")
    }

    #[test]
    fn sha256_matches_fips_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            sha256_hex(&vec![b'a'; 1_000_000]),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn canonical_json_matches_python_ensure_ascii_sort_keys_compact() {
        let v = json!({"b": 1, "a": "x\u{7f}\u{e9}\u{1f600}\n\u{1}\"\\/", "c": [true, null, -3]});
        // json.dumps(..., ensure_ascii=True, sort_keys=True, separators=(',', ':'))
        assert_eq!(
            canonical_json(&v).unwrap(),
            r#"{"a":"x\u007f\u00e9\ud83d\ude00\n\u0001\"\\/","b":1,"c":[true,null,-3]}"#
        );
        assert!(canonical_json(&json!({"f": 1.5})).is_err());
    }

    #[test]
    fn iso_timestamp_matches_python_isoformat() {
        assert_eq!(iso_utc_millis(0), "1970-01-01T00:00:00.000+00:00");
        assert_eq!(
            iso_utc_millis(1_761_350_400_123_456_789),
            "2025-10-25T00:00:00.123+00:00"
        );
        assert_eq!(
            iso_utc_millis(951_782_400_999_000_000),
            "2000-02-29T00:00:00.999+00:00"
        );
    }

    #[test]
    // fsync(2) is counted by interposing the libc symbol; Linux only.
    #[cfg_attr(not(target_os = "linux"), ignore)]
    fn append_chains_and_fsyncs_every_record() {
        let path = test_path("chain");
        SYNC_CALLS.with(|c| c.set(0));
        let mut fields = Map::new();
        fields.insert("kind".into(), json!("k"));
        let first = append(&path, fields.clone()).unwrap();
        // The record and, for a new file, its directory entry.
        assert_eq!(SYNC_CALLS.with(|c| c.get()), 2);
        let second = append(&path, fields).unwrap();
        assert_eq!(SYNC_CALLS.with(|c| c.get()), 3);
        assert_eq!(first["chain_prev"], json!(""));
        assert_eq!(second["chain_prev"], first["chain_hash"]);
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let mut row: Value = serde_json::from_str(lines[1]).unwrap();
        let hash = row.as_object_mut().unwrap().remove("chain_hash").unwrap();
        assert_eq!(
            hash,
            json!(sha256_hex(canonical_json(&row).unwrap().as_bytes()))
        );
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    fn lines(path: &Path) -> Vec<String> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn a_record_after_a_torn_tail_is_a_line_of_its_own() {
        let path = test_path("torn");
        let mut fields = Map::new();
        fields.insert("kind".into(), json!("k"));
        let first = append(&path, fields.clone()).unwrap();
        // A crash cut the next write short: no closing brace, no newline.
        let mut fh = OpenOptions::new().append(true).open(&path).unwrap();
        fh.write_all(br#"{"kind":"k","chain_prev":"#).unwrap();
        drop(fh);
        let after = append(&path, fields.clone()).unwrap();
        let rows = lines(&path);
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert_eq!(rows[1], r#"{"kind":"k","chain_prev":"#);
        let parsed: Value =
            serde_json::from_str(&rows[2]).expect("record after the torn line parses alone");
        assert_eq!(parsed, after);
        // The torn line gives no head, as in P0AuditLogger: chain_prev is empty.
        assert_eq!(after["chain_prev"], json!(""));
        assert_ne!(after["chain_prev"], first["chain_hash"]);
        // The chain continues normally from the new record.
        let next = append(&path, fields).unwrap();
        assert_eq!(next["chain_prev"], after["chain_hash"]);
        assert_eq!(lines(&path).len(), 4);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    // fsync(2) is counted by interposing the libc symbol; Linux only.
    #[cfg_attr(not(target_os = "linux"), ignore)]
    fn a_failed_directory_fsync_is_retried_on_the_next_append() {
        let path = test_path("dirsync");
        let mut fields = Map::new();
        fields.insert("kind".into(), json!("k"));
        SYNC_CALLS.with(|c| c.set(0));
        FAIL_NEXT_DIR_SYNC.with(|c| c.set(true));
        assert!(append(&path, fields.clone()).is_err());
        // The record itself was written and fsynced; only the directory failed.
        assert_eq!(SYNC_CALLS.with(|c| c.get()), 1);
        assert_eq!(lines(&path).len(), 1);
        append(&path, fields.clone()).unwrap();
        // File and, retried, the directory.
        assert_eq!(SYNC_CALLS.with(|c| c.get()), 3);
        append(&path, fields).unwrap();
        assert_eq!(SYNC_CALLS.with(|c| c.get()), 4);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn append_refuses_a_symlinked_chain_and_caller_chain_fields() {
        let path = test_path("symlink");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let target = path.with_file_name("elsewhere");
        fs::write(&target, b"").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(append(&path, Map::new()).is_err());
        let mut forged = Map::new();
        forged.insert("chain_prev".into(), json!(""));
        assert!(append(&path.with_file_name("other.jsonl"), forged).is_err());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn monotonic_clock_is_available_and_does_not_go_back() {
        let a = monotonic_ns().expect("monotonic clock");
        let b = monotonic_ns().expect("monotonic clock");
        assert!(b >= a);
    }
    #[test]
    fn finite_streaming_sha_matches_independent_boundary_vectors() {
        let cases = [
            (
                55,
                "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
            ),
            (
                56,
                "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
            ),
            (
                63,
                "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
            ),
            (
                64,
                "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
            ),
            (
                65,
                "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
            ),
            (
                127,
                "c57e9278af78fa3cab38667bef4ce29d783787a2f731d4e12200270f0c32320a",
            ),
            (
                128,
                "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e",
            ),
            (
                129,
                "c12cb024a2e5551cca0e08fce8f1c5e314555cc3fef6329ee994a3db752166ae",
            ),
        ];
        for (length, expected) in cases {
            for stride in [1, 7, 55, 64, 65, 1024] {
                let mut hash = Sha256::new();
                for part in vec![b'a'; length].chunks(stride) {
                    hash.update(part).unwrap();
                }
                assert_eq!(hash.hex(), expected);
                assert_eq!(hash.hex(), expected);
            }
        }
        let mut hash = Sha256::new();
        for _ in 0..1000 {
            hash.update(&[b'a'; 1000]).unwrap();
        }
        assert_eq!(
            hash.hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        hash.bytes = u64::MAX / 8;
        assert!(hash.update(b"x").is_err());
    }
}
