//! aegisx-exec-guard: refuse a few unmistakable attack shapes at exec time, in-kernel.
//!
//! Runs as a hardened system service (see scripts/install-exec-guard.sh). It loads
//! one BPF LSM program (bprm_check_security), proves with a start-up self-test that
//! ordinary programs still run and that the attack shapes are refused, then
//! streams every decision to `<state>/events.jsonl` for AegisX Protect to show.
//!
//! Safety first:
//!   * fail-open self-test: if a normal program cannot start under the guard, the
//!     guard switches itself to audit (log, never deny) before doing anything else;
//!   * circuit breaker: BREAKER_PROGRAMS *different* programs refused within a minute
//!     drops to audit for BREAKER_REARM — a mistake costs log lines, not a broken
//!     desktop. One program retrying in a loop (what a reverse shell does) never
//!     trips it, or an attacker could switch the guard off by being refused;
//!   * stopping the process detaches the program (nothing persists in the kernel).

use std::ffi::{CString, OsStr};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use libbpf_rs::{MapCore, MapFlags, ObjectBuilder, RingBufferBuilder};

const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/exec_guard.bpf.o"));
const MODE_AUDIT: u32 = 1;
const MODE_ENFORCE: u32 = 2;
const EVENT_SIZE: usize = 4 * 4 + 16 + 32 + 256;
const BREAKER_PROGRAMS: usize = 8;
const BREAKER_WINDOW: Duration = Duration::from_secs(60);
const BREAKER_REARM: Duration = Duration::from_secs(300);
const NOBODY: u32 = 65534;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// Trips on many different (starter, program) pairs, re-arms by itself.
#[derive(Default)]
struct Breaker {
    recent: Vec<(Instant, String)>,
    tripped: Option<Instant>,
}

impl Breaker {
    fn refused(&mut self, now: Instant, starter: &str, program: &str) {
        self.recent.push((now, format!("{starter}\0{program}")));
    }

    /// Some(true) = just tripped, Some(false) = just re-armed, None = no change.
    fn update(&mut self, now: Instant) -> Option<bool> {
        self.recent.retain(|(t, _)| now.duration_since(*t) < BREAKER_WINDOW);
        if let Some(since) = self.tripped {
            if now.duration_since(since) < BREAKER_REARM {
                return None;
            }
            self.tripped = None;
            self.recent.clear();
            return Some(false);
        }
        let programs: std::collections::HashSet<&str> =
            self.recent.iter().map(|(_, key)| key.as_str()).collect();
        if programs.len() < BREAKER_PROGRAMS {
            return None;
        }
        self.tripped = Some(now);
        Some(true)
    }
}

struct Options {
    mode: u32,
    min_uid: u32,
    state: PathBuf,
    event_gid: Option<u32>,
    self_test: bool,
}

fn options() -> Result<Options, String> {
    let mut o = Options {
        mode: MODE_ENFORCE,
        min_uid: 1000,
        state: PathBuf::from("/run/aegisx-guard"),
        event_gid: None,
        self_test: true,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let value = || args.get(i + 1).cloned().ok_or(format!("{} needs a value", args[i]));
        match args[i].as_str() {
            "--mode" => {
                o.mode = match value()?.as_str() {
                    "enforce" => MODE_ENFORCE,
                    "audit" => MODE_AUDIT,
                    other => return Err(format!("unknown mode {other}")),
                };
                i += 1;
            }
            "--min-uid" => {
                o.min_uid = value()?.parse().map_err(|_| "bad --min-uid")?;
                i += 1;
            }
            "--state-dir" => {
                o.state = PathBuf::from(value()?);
                i += 1;
            }
            "--event-gid" => {
                o.event_gid = Some(value()?.parse().map_err(|_| "bad --event-gid")?);
                i += 1;
            }
            "--no-self-test" => o.self_test = false,
            other => return Err(format!("unknown argument {other}")),
        }
        i += 1;
    }
    Ok(o)
}

fn now_iso() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
    format!("{secs:.3}")
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn reason_name(reason: u32) -> &'static str {
    match reason {
        1 => "SHELL_SOCKET",
        2 => "MEMFD",
        3 => "SHM",
        4 => "SHELL_PIPE",
        _ => "UNKNOWN",
    }
}

fn set_mode(map: &dyn MapCore, mode: u32, min_uid: u32) -> Result<(), String> {
    let mut value = Vec::with_capacity(8);
    value.extend_from_slice(&mode.to_ne_bytes());
    value.extend_from_slice(&min_uid.to_ne_bytes());
    map.update(&0u32.to_ne_bytes(), &value, MapFlags::ANY)
        .map_err(|e| format!("cannot set guard mode: {e}"))
}

// ---------------- self-test (runs real execs under uid nobody) ----------------

/// Fork, drop to nobody, run `body` (which ends in an exec). Returns the child's
/// exit status: 0 = the exec ran, 77 = the exec was refused with EPERM.
fn child_as_nobody(body: impl FnOnce()) -> i32 {
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(NOBODY) != 0
                || libc::setuid(NOBODY) != 0
            {
                libc::_exit(90);
            }
            body();
            let refused = *libc::__errno_location() == libc::EPERM;
            libc::_exit(if refused { 77 } else { 91 });
        }
        if pid < 0 {
            return -1;
        }
        let mut status = 0;
        libc::waitpid(pid, &mut status, 0);
        if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { -2 }
    }
}

fn exec_true() {
    let path = CString::new("/usr/bin/true").unwrap();
    let argv = [path.as_ptr(), std::ptr::null()];
    unsafe { libc::execv(path.as_ptr(), argv.as_ptr()) };
}

fn test_normal_exec() -> bool {
    child_as_nobody(exec_true) == 0
}

fn test_shell_socket() -> i32 {
    let listener = match std::net::TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(_) => return -1,
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let code = child_as_nobody(|| unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes([127, 0, 0, 1]) },
            sin_zero: [0; 8],
        };
        if libc::connect(fd, &addr as *const _ as *const libc::sockaddr,
                         std::mem::size_of::<libc::sockaddr_in>() as u32) != 0 {
            libc::_exit(92);
        }
        libc::dup2(fd, 0);
        libc::dup2(fd, 1);
        let sh = CString::new("/bin/sh").unwrap();
        let c = CString::new("-c").unwrap();
        let exit = CString::new("exit 0").unwrap();
        let argv = [sh.as_ptr(), c.as_ptr(), exit.as_ptr(), std::ptr::null()];
        libc::execv(sh.as_ptr(), argv.as_ptr());
    });
    drop(listener);
    code
}

fn test_memfd() -> i32 {
    let image = match fs::read("/usr/bin/true") {
        Ok(b) => b,
        Err(_) => return -1,
    };
    child_as_nobody(|| unsafe {
        let name = CString::new("aegisx-selftest").unwrap();
        let fd = libc::memfd_create(name.as_ptr(), 0);
        if fd < 0 {
            libc::_exit(93);
        }
        libc::write(fd, image.as_ptr() as *const libc::c_void, image.len());
        let path = CString::new(format!("/proc/self/fd/{fd}")).unwrap();
        let argv = [path.as_ptr(), std::ptr::null()];
        libc::execv(path.as_ptr(), argv.as_ptr());
    })
}

fn test_shm() -> i32 {
    let path = format!("/dev/shm/aegisx-selftest-{}", std::process::id());
    if fs::copy("/usr/bin/true", &path).is_err() {
        return -1;
    }
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o755));
    let target = CString::new(path.clone()).unwrap();
    let code = child_as_nobody(|| unsafe {
        let argv = [target.as_ptr(), std::ptr::null()];
        libc::execv(target.as_ptr(), argv.as_ptr());
    });
    let _ = fs::remove_file(&path);
    code
}

// ---------------- event log ----------------

struct EventLog {
    path: PathBuf,
    gid: Option<u32>,
}

impl EventLog {
    fn write(&self, record: &serde_json::Value) {
        let line = format!("{record}\n");
        print!("{line}");
        let _ = std::io::stdout().flush();
        if let Ok(meta) = fs::metadata(&self.path) {
            if meta.len() > 1024 * 1024 {
                let _ = fs::rename(&self.path, self.path.with_extension("jsonl.1"));
            }
        }
        let created = !self.path.exists();
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = file.write_all(line.as_bytes());
            if created {
                let mode = if self.gid.is_some() { 0o640 } else { 0o644 };
                let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(mode));
                if let Some(gid) = self.gid {
                    let p = CString::new(self.path.as_os_str().as_encoded_bytes()).unwrap();
                    unsafe { libc::chown(p.as_ptr(), 0, gid) };
                }
            }
        }
    }
}

fn write_status(dir: &Path, status: &serde_json::Value) {
    let tmp = dir.join("status.json.tmp");
    if fs::write(&tmp, format!("{status}\n")).is_ok() {
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
        let _ = fs::rename(&tmp, dir.join("status.json"));
    }
}

fn run() -> Result<(), String> {
    let opts = options()?;
    fs::create_dir_all(&opts.state).map_err(|e| format!("state dir: {e}"))?;
    let _ = fs::set_permissions(&opts.state, fs::Permissions::from_mode(0o755));
    let log = EventLog { path: opts.state.join("events.jsonl"), gid: opts.event_gid };

    let mut builder = ObjectBuilder::default();
    let open = builder.open_memory(OBJECT).map_err(|e| format!("open BPF object: {e}"))?;
    let object = open.load().map_err(|e| format!("load BPF object (verifier/LSM): {e}"))?;
    let config = object
        .maps()
        .find(|m| m.name() == OsStr::new("guard_config"))
        .ok_or("config map missing")?;
    set_mode(&config, opts.mode, opts.min_uid)?;
    drop(config);
    let link = object
        .progs_mut()
        .find(|p| p.name() == OsStr::new("aegisx_exec_guard"))
        .ok_or("program missing")?
        .attach_lsm()
        .map_err(|e| format!("attach LSM program: {e}"))?;

    let records: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&records);
    let events = object.maps().find(|m| m.name() == OsStr::new("events")).ok_or("events map")?;
    let mut ring = RingBufferBuilder::new();
    ring.add(&events, move |data| {
        if let Ok(mut q) = sink.lock() {
            q.push(data.to_vec());
        }
        0
    })
    .map_err(|e| format!("ring buffer: {e}"))?;
    let ring = ring.build().map_err(|e| format!("ring buffer: {e}"))?;

    // ---- self-test, before trusting ourselves with everyone's execs ----
    let mut mode = opts.mode;
    let mut self_test = serde_json::json!({"ran": false});
    if opts.self_test && unsafe { libc::geteuid() } == 0 {
        let normal = test_normal_exec();
        if !normal && mode == MODE_ENFORCE {
            mode = MODE_AUDIT; // fail OPEN: a normal program was refused
            let config = object.maps().find(|m| m.name() == OsStr::new("guard_config")).ok_or("config")?;
            set_mode(&config, mode, opts.min_uid)?;
        }
        let shell = test_shell_socket();
        let memfd = test_memfd();
        let shm = test_shm();
        self_test = serde_json::json!({
            "ran": true,
            "normal_program_runs": normal,
            "reverse_shell_refused": shell == 77,
            "memfd_exec_refused": memfd == 77,
            "shm_exec_refused": shm == 77,
            "codes": [shell, memfd, shm],
        });
        let _ = ring.consume(); // self-test decisions are not user events
        if let Ok(mut q) = records.lock() {
            q.clear();
        }
    }
    let started = now_iso();
    let status = |mode: u32, denied: u64, breaker: bool| {
        serde_json::json!({
            "pid": std::process::id(), "started": started,
            "requested_mode": if opts.mode == MODE_ENFORCE {"enforce"} else {"audit"},
            "mode": if mode == MODE_ENFORCE {"enforce"} else {"audit"},
            "min_uid": opts.min_uid, "self_test": self_test, "denied_total": denied,
            "breaker_tripped": breaker, "heartbeat": now_iso(),
        })
    };
    write_status(&opts.state, &status(mode, 0, false));
    log.write(&serde_json::json!({"ts": now_iso(), "kind": "guard_started",
                                  "mode": if mode == MODE_ENFORCE {"enforce"} else {"audit"},
                                  "self_test": self_test}));

    unsafe {
        libc::signal(libc::SIGTERM, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
    }
    let mut denied_total: u64 = 0;
    let mut breaker = Breaker::default();
    let mut last_status = Instant::now();
    while !STOP.load(Ordering::SeqCst) {
        let _ = ring.poll(Duration::from_millis(500));
        let batch: Vec<Vec<u8>> = records.lock().map(|mut q| std::mem::take(&mut *q)).unwrap_or_default();
        for data in batch {
            if data.len() < EVENT_SIZE {
                continue;
            }
            let u = |o: usize| u32::from_ne_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
            let (pid, uid, reason, denied) = (u(0), u(4), u(8), u(12) != 0);
            if denied {
                denied_total += 1;
                breaker.refused(Instant::now(), &cstr(&data[16..32]), &cstr(&data[32..64]));
            }
            log.write(&serde_json::json!({
                "ts": now_iso(), "kind": if denied {"exec_blocked"} else if reason == 4 {"exec_observed"} else {"exec_would_block"},
                "pid": pid, "uid": uid, "reason": reason_name(reason),
                "comm": cstr(&data[16..32]), "name": cstr(&data[32..64]),
                "filename": cstr(&data[64..320]),
            }));
        }
        if opts.mode == MODE_ENFORCE && self_test["normal_program_runs"] != false {
            if let Some(tripped) = breaker.update(Instant::now()) {
                mode = if tripped { MODE_AUDIT } else { MODE_ENFORCE };
                let config =
                    object.maps().find(|m| m.name() == OsStr::new("guard_config")).ok_or("config")?;
                set_mode(&config, mode, opts.min_uid)?;
                log.write(&serde_json::json!({
                    "ts": now_iso(),
                    "kind": if tripped {"guard_breaker"} else {"guard_rearmed"},
                    "message": if tripped {
                        "many different programs refused in a minute: audit (log only) for 5 minutes"
                    } else { "enforcing again" }}));
                write_status(&opts.state, &status(mode, denied_total, tripped));
            }
        }
        if last_status.elapsed() > Duration::from_secs(10) {
            write_status(&opts.state, &status(mode, denied_total, breaker.tripped.is_some()));
            last_status = Instant::now();
        }
    }
    drop(link); // detach: the kernel keeps nothing once we exit
    log.write(&serde_json::json!({"ts": now_iso(), "kind": "guard_stopped"}));
    let _ = fs::remove_file(opts.state.join("status.json"));
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("aegisx-exec-guard: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_program_retrying_never_disarms_the_guard() {
        let (mut breaker, start) = (Breaker::default(), Instant::now());
        for i in 0..500 {
            let now = start + Duration::from_millis(i * 100);
            breaker.refused(now, "bash", "bash");
            assert_eq!(breaker.update(now), None);
        }
    }

    #[test]
    fn many_different_programs_trip_then_rearm() {
        let (mut breaker, start) = (Breaker::default(), Instant::now());
        for i in 0..BREAKER_PROGRAMS {
            breaker.refused(start, &format!("app{i}"), "sh");
        }
        assert_eq!(breaker.update(start), Some(true));
        assert_eq!(breaker.update(start + BREAKER_REARM / 2), None);
        assert_eq!(breaker.update(start + BREAKER_REARM), Some(false));
        assert_eq!(breaker.update(start + BREAKER_REARM), None);
    }

    #[test]
    fn refusals_spread_over_time_do_not_add_up() {
        let (mut breaker, start) = (Breaker::default(), Instant::now());
        for i in 0..50u32 {
            let now = start + BREAKER_WINDOW * i;
            breaker.refused(now, &format!("app{i}"), "sh");
            assert_eq!(breaker.update(now), None);
        }
    }
}
