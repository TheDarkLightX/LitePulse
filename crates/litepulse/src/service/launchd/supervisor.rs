//! The LaunchAgent's single supervisor. Both children use the generation
//! selected by the launcher, even if the current link later changes.

use std::{
    collections::BTreeMap,
    os::unix::fs::FileExt,
    process::{Child, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use litepulse::disk::{DiskGuard, DiskLimits, DiskUsage, POLL_INTERVAL};
use rustix::{
    fs::fstatvfs,
    process::{Pid, Signal, kill_process},
};
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    flag,
};

use super::*;

/// The stock launcher saves its newest 64 outbound peers every 10 seconds,
/// and gives cached peers 120 seconds to connect before checking once a minute.
/// Retain that policy and file format for the pinned discv5 panic workaround.
const PEER_SAVE: Duration = Duration::from_secs(10);
const PEER_GRACE: Duration = Duration::from_secs(120);
const PEER_RECHECK: Duration = Duration::from_secs(60);
const PEER_CACHE_SIZE: usize = 64;
/// The stock launcher resumes discovery below three connected peers.
const MIN_PEERS: u64 = 3;

pub(super) fn main(root: &Path, name: &str) -> ServiceResult<i32> {
    let instance = Instance::current(Instant::now() + BEACON_DEADLINE)?;
    if instance.root != root || !valid_generation(name) {
        return Err("The LaunchAgent must run a generation of the fixed account root".into());
    }
    let cancelled = Arc::new(AtomicBool::new(false));
    flag::register(SIGTERM, Arc::clone(&cancelled))?;
    flag::register(SIGINT, Arc::clone(&cancelled))?;
    let lease = regular(&root.join(RUN_LEASE), instance.uid, OFlags::RDWR)?
        .ok_or("The supervisor lease is missing")?;
    // A second invocation must not wait through a withdrawal or deletion.
    lease.try_lock()?;
    let named = regular(&root.join(RUN_LEASE), instance.uid, OFlags::RDWR)?
        .ok_or("The supervisor lease was removed")?;
    same_inode(&lease, &named)?;
    if instance.root_kind()? != RootKind::Current || !instance.owned_plist(LABEL)? {
        return Err("The LitePulse LaunchAgent was withdrawn".into());
    }
    let generation = instance.generation(name)?;
    let gate = directory(&generation, instance.uid)?.ok_or("The generation was removed")?;
    let layout = instance.layout(&generation);
    if env::current_exe()? != layout.executable {
        return Err("The supervisor is not running the selected generation".into());
    }
    let mut admission = Admission {
        instance: &instance,
        name,
        gate,
        committed: false,
    };
    if !admission.allowed()? {
        // The installer disappeared before committing. A service command will
        // restore the last verified generation. Leave this job idle until then.
        return Ok(0);
    }
    regular(&layout.lighthouse(), instance.uid, OFlags::RDONLY)?
        .ok_or("The installed Lighthouse executable is missing")?;
    regular(&layout.secret(), instance.uid, OFlags::RDONLY)?
        .filter(|secret| secret.metadata().is_ok_and(|info| info.mode() & 0o077 == 0))
        .ok_or("The Engine JWT file is missing or its permissions are unsafe")?;
    let saved = instance.generation_record(name)?;
    let [rpc_log, beacon_log, supervisor_log] = instance
        .log_paths()
        .map(|path| Log::open(path, instance.uid));
    let disk = DiskGuard::new(
        instance.data().join("litepulse"),
        vec![instance.data().join("lighthouse")],
        DiskLimits::default(),
    )?;
    let mut stack = Stack {
        instance: &instance,
        layout,
        saved,
        cancelled,
        disk,
        logs: [rpc_log?, beacon_log?, supervisor_log?],
        rpc: None,
        beacon: None,
    };
    let result = stack.run(&mut admission);
    let stopped = stack.stop_pair();
    if let Err(error) = &result {
        stack.note(&error.to_string());
    }
    // If the children could not be reaped, launchd tears down the job's
    // process group. Keep that failure distinct from a deliberate idle exit.
    stopped?;
    result
}

struct Admission<'a> {
    instance: &'a Instance,
    name: &'a str,
    gate: File,
    committed: bool,
}

impl Admission<'_> {
    fn allowed(&mut self) -> ServiceResult<bool> {
        if self.committed {
            return Ok(true);
        }
        let installer_alive = match self.gate.try_lock() {
            Ok(()) => {
                self.gate.unlock()?;
                false
            }
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Error(error)) => return Err(error.into()),
        };
        // Read after trying the lease: its release after commit cannot make a
        // supervisor reject a generation it sees in verified.
        let state = self.instance.state()?;
        self.committed = state.verified.as_deref() == Some(self.name);
        Ok(self.committed
            || (installer_alive
                && state
                    .pending
                    .is_some_and(|pending| pending.generation == self.name)))
    }
}

struct Stack<'a> {
    instance: &'a Instance,
    layout: Layout,
    saved: SavedRecord,
    cancelled: Arc<AtomicBool>,
    disk: DiskGuard,
    logs: [Log; LOG_NAMES.len()],
    rpc: Option<Child>,
    beacon: Option<Child>,
}

impl Stack<'_> {
    fn run(&mut self, admission: &mut Admission<'_>) -> ServiceResult<i32> {
        let mut discovery = true;
        let mut next_check = Instant::now();
        let mut save_at = Instant::now();
        let mut find_at = Instant::now();
        let mut known = self.read_peers().unwrap_or_default();
        loop {
            if self.cancelled.load(Ordering::Relaxed) || !admission.allowed()? {
                return Ok(0);
            }
            if let Some(exit) = exited(&mut self.rpc)? {
                return Err(
                    format!("LitePulse exited ({exit}); launchd will restart the stack").into(),
                );
            }
            if let Some(exit) = exited(&mut self.beacon)? {
                self.note(&format!(
                    "Lighthouse exited ({exit}); restarting on the existing database"
                ));
                discovery = known.is_empty();
            }
            let now = Instant::now();
            if self.beacon.is_none() || now >= next_check {
                let usage = self.measure()?;
                if usage.watched > self.budget() && (self.beacon.is_some() || self.rpc.is_some()) {
                    self.note(&format!(
                        "Beacon use is {} bytes, above its {} byte budget; re-checkpointing",
                        usage.watched,
                        self.budget()
                    ));
                    self.stop_pair()?;
                }
                for log in &self.logs {
                    if let Err(error) = log.rotate(self.instance.uid) {
                        self.note(&format!(
                            "Log rotation for {} skipped: {error}",
                            log.path.display()
                        ));
                    }
                }
                next_check = Instant::now() + POLL_INTERVAL;

                if self.beacon.is_none() {
                    if !self.start_beacon(discovery, &known, admission)? {
                        return Ok(0);
                    }
                    let now = Instant::now();
                    save_at = now + PEER_SAVE;
                    find_at = now + PEER_GRACE;
                }
                if self.rpc.is_none()
                    && !self.cancelled.load(Ordering::Relaxed)
                    && admission.allowed()?
                {
                    self.rpc = Some(self.start_rpc()?);
                }
            }
            let now = Instant::now();
            let peer_deadline = now + BEACON_DEADLINE;
            if now >= save_at {
                save_at = now + PEER_SAVE;
                if let Err(error) = self.save_peers(&mut known, peer_deadline) {
                    self.note(&format!("Beacon peer cache was not updated: {error}"));
                }
            }
            if !discovery && now >= find_at && !self.cancelled.load(Ordering::Relaxed) {
                find_at = now + PEER_RECHECK;
                let beacon = Beacon::new(&self.saved.record.beacon_url(), BEACON_BYTES)?;
                if beacon.peer_count(peer_deadline).unwrap_or_default() < MIN_PEERS {
                    self.note(
                        "Too few cached peers are connected; restarting Lighthouse with discovery",
                    );
                    stop_beacon(&mut self.beacon)?;
                    discovery = true;
                }
            }
            thread::sleep(UNLOAD_POLL);
        }
    }

    fn measure(&self) -> ServiceResult<DiskUsage> {
        let usage = self.disk.measure()?;
        if usage.execution > DEFAULT_EXECUTION_LIMIT {
            return Err(format!(
                "Execution data uses {} bytes and exceeds its {} byte limit",
                usage.execution, DEFAULT_EXECUTION_LIMIT
            )
            .into());
        }
        Ok(usage)
    }

    fn budget(&self) -> u64 {
        self.saved.beacon_budget_mib * MIB
    }

    fn note(&self, text: &str) {
        let mut log = &self.logs[2].file;
        if writeln!(log, "litepulse supervisor: {text}").is_err() {
            eprintln!("litepulse supervisor: {text}");
        }
    }

    fn start_rpc(&self) -> ServiceResult<Child> {
        self.logs[0].spawn(rpc_command(&self.layout, &self.saved), self.instance.uid)
    }

    fn start_beacon(
        &mut self,
        discovery: bool,
        known: &BTreeMap<String, String>,
        admission: &mut Admission<'_>,
    ) -> ServiceResult<bool> {
        // Re-check even for a warm restart, before spawning either child on
        // a new supervisor run. The execution guard uses this same accounting.
        let usage = self.measure()?;
        let marker = self.instance.data().join(BEACON_RECHECKPOINT);
        let over_budget = usage.watched > self.budget();
        if over_budget {
            if regular(&marker, self.instance.uid, OFlags::RDONLY)?.is_some() {
                self.budget_blocked(usage.watched);
                return Ok(false);
            }
            platform::check_recheckpoint(
                &self.instance.data().join("lighthouse"),
                self.instance.uid,
            )?;
            // Durable before --purge-db. A crash or unsuccessful purge cannot
            // trigger another destructive retry while the overage persists.
            write_atomic(&marker, b"Beacon re-checkpoint started\n")?;
            self.note(&format!(
                "Beacon use is {} bytes; starting once with --purge-db",
                usage.watched
            ));
        } else {
            remove_file(&marker)?;
        }
        if self.cancelled.load(Ordering::Relaxed) || !admission.allowed()? {
            return Ok(false);
        }
        let record = &self.saved.record;
        let (network, checkpoint) = record.consensus();
        let mut command = Command::new(self.layout.lighthouse());
        command
            .args(["bn", &format!("--network={network}")])
            .arg(option_path(
                "--datadir=",
                &self.instance.data().join("lighthouse"),
            ))
            .arg(format!(
                "--execution-endpoint=http://127.0.0.1:{}",
                record.engine_port
            ))
            .arg(option_path("--execution-jwt=", &self.instance.secret()))
            .args([
                &format!("--checkpoint-sync-url={checkpoint}"),
                "--http",
                "--http-address=127.0.0.1",
                &format!("--http-port={}", record.beacon_port),
                &format!("--port={}", record.p2p_port),
                &format!("--target-peers={}", LIGHTHOUSE_TARGET_PEERS),
                "--prune-payloads=true",
                "--logfile-max-number=0",
                &format!("--suggested-fee-recipient={PROBE_ADDRESS}"),
                LIGHTHOUSE_NO_DEPOSITS,
                "--disable-upnp",
                "--disable-enr-auto-update",
            ]);
        if !known.is_empty() {
            let addresses = known
                .values()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(",");
            command.arg(format!("--libp2p-addresses={addresses}"));
            if !discovery {
                command.arg("--disable-discovery");
            }
        }
        if over_budget {
            command.arg("--purge-db");
        }
        self.beacon = Some(self.logs[1].spawn(command, self.instance.uid)?);
        if !over_budget {
            return Ok(true);
        }
        let deadline = Instant::now() + STARTUP_WAIT;
        loop {
            if self.cancelled.load(Ordering::Relaxed) || !admission.allowed()? {
                return Ok(false);
            }
            let bytes = self.measure()?.watched;
            if bytes <= self.budget() {
                remove_file(&marker)?;
                return Ok(true);
            }
            if Instant::now() >= deadline || exited(&mut self.beacon)?.is_some() {
                self.budget_blocked(bytes);
                return Ok(false);
            }
            thread::sleep(UNLOAD_POLL.min(remaining(deadline).unwrap_or_default()));
        }
    }

    fn budget_blocked(&self, bytes: u64) {
        self.note(&format!(
            "Beacon re-checkpoint did not bring {} under budget ({bytes} > {} bytes).             Move retained files out of the Beacon data directory, then run service start.",
            self.instance.data().join("lighthouse").display(), self.budget(),
        ));
    }

    fn read_peers(&self) -> ServiceResult<BTreeMap<String, String>> {
        let path = self.instance.data().join("lighthouse/known-peers.txt");
        let peers = read_text(&path, self.instance.uid)?.unwrap_or_default();
        Ok(peers
            .lines()
            .filter_map(|line| {
                let (id, address) = line.split_once(' ')?;
                peer_entry(id, address)
            })
            .take(PEER_CACHE_SIZE)
            .collect())
    }

    fn save_peers(
        &self,
        known: &mut BTreeMap<String, String>,
        deadline: Instant,
    ) -> ServiceResult<()> {
        let address = (Ipv4Addr::LOCALHOST, self.saved.record.beacon_port).into();
        let answer = match exchange_until(
            address,
            "GET /eth/v1/node/peers?state=connected&direction=outbound HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            deadline,
        ) {
            Ok(answer) if answer.code == 200 => answer,
            _ => return Ok(()),
        };
        let value: Value = serde_json::from_slice(&answer.body)?;
        let Some(peers) = value["data"].as_array() else {
            return Ok(());
        };
        let mut newest = peers
            .iter()
            .filter_map(|peer| {
                peer_entry(
                    peer["peer_id"].as_str()?,
                    peer["last_seen_p2p_address"].as_str()?,
                )
            })
            .take(PEER_CACHE_SIZE)
            .collect::<BTreeMap<_, _>>();
        if newest.is_empty() {
            return Ok(());
        }
        for (id, address) in known.iter() {
            if newest.len() == PEER_CACHE_SIZE {
                break;
            }
            newest.entry(id.clone()).or_insert_with(|| address.clone());
        }
        if *known != newest {
            let text: String = newest
                .iter()
                .map(|(id, address)| format!("{id} {address}\n"))
                .collect();
            write_atomic(
                &self.instance.data().join("lighthouse/known-peers.txt"),
                text.as_bytes(),
            )?;
            *known = newest;
        }
        Ok(())
    }

    fn stop_pair(&mut self) -> ServiceResult<()> {
        let now = Instant::now();
        // Both receive TERM before waiting for either, with parallel grace periods.
        let rpc = terminate(&mut self.rpc);
        let beacon = terminate(&mut self.beacon);
        let rpc_wait = reap(&mut self.rpc, now + RPC_GRACE);
        let beacon_wait = reap(&mut self.beacon, now + BEACON_GRACE);
        // Reap LitePulse at its own deadline even if Lighthouse needs its full window.
        rpc.and(beacon).and(rpc_wait).and(beacon_wait)?;
        Ok(())
    }
}

pub(super) fn rpc_command(layout: &Layout, saved: &SavedRecord) -> Command {
    let record = &saved.record;
    let mut command = Command::new(&layout.executable);
    command
        .args([
            "--network",
            record.network.params().name,
            "--listen",
            &record.listen.to_string(),
            "--beacon",
            &record.beacon_url(),
        ])
        .arg("--datadir")
        .arg(layout.data.join("litepulse"))
        .arg("--disk.watch")
        .arg(layout.data.join("lighthouse"))
        .args([
            "--authrpc.listen",
            &format!("127.0.0.1:{}", record.engine_port),
        ])
        .arg("--authrpc.jwtsecret")
        .arg(layout.secret());
    if !saved.transaction_relay {
        command.arg(DISABLE_TRANSACTION_RELAY);
    }
    command
}

fn option_path(prefix: &str, path: &Path) -> OsString {
    let mut option = OsString::from(prefix);
    option.push(path);
    option
}

fn peer_entry(id: &str, address: &str) -> Option<(String, String)> {
    if id.is_empty()
        || !id.bytes().all(|byte| byte.is_ascii_alphanumeric())
        || !address.starts_with('/')
        || address.contains(',')
        || address.chars().any(char::is_whitespace)
    {
        return None;
    }
    let address = if address.contains("/p2p/") {
        address.to_owned()
    } else {
        format!("{address}/p2p/{id}")
    };
    Some((id.to_owned(), address))
}

fn exited(process: &mut Option<Child>) -> io::Result<Option<std::process::ExitStatus>> {
    let status = match process {
        Some(child) => child.try_wait()?,
        None => None,
    };
    if status.is_some() {
        *process = None;
    }
    Ok(status)
}

fn terminate(process: &mut Option<Child>) -> io::Result<()> {
    exited(process)?;
    if let Some(child) = process {
        let pid = Pid::from_raw(i32::try_from(child.id()).map_err(io::Error::other)?)
            .ok_or_else(|| io::Error::other("invalid child PID"))?;
        match kill_process(pid, Signal::Term) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => (),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn reap(process: &mut Option<Child>, deadline: Instant) -> io::Result<()> {
    while process.is_some() {
        exited(process)?;
        if process.is_none() {
            break;
        }
        if let Ok(left) = remaining(deadline) {
            thread::sleep(UNLOAD_POLL.min(left));
        } else {
            let child = process.as_mut().unwrap();
            child.kill()?;
            thread::sleep(UNLOAD_POLL);
            exited(process)?;
            if process.is_some() {
                return Err(io::Error::other("A child did not exit after SIGKILL"));
            }
        }
    }
    Ok(())
}

fn stop_beacon(process: &mut Option<Child>) -> io::Result<()> {
    let deadline = Instant::now() + BEACON_GRACE;
    let term = terminate(process);
    term.and(reap(process, deadline))
}

struct Log {
    path: PathBuf,
    file: File,
}

impl Log {
    fn open(path: PathBuf, uid: u32) -> ServiceResult<Self> {
        let file = regular(&path, uid, OFlags::RDWR | OFlags::APPEND)?
            .ok_or_else(|| format!("Missing log: {}", path.display()))?;
        Ok(Self { path, file })
    }

    fn check_inode(&self, uid: u32) -> ServiceResult<()> {
        let named = regular(&self.path, uid, OFlags::RDONLY)?.ok_or("log file was moved")?;
        same_inode(&self.file, &named)?;
        if self.file.metadata()?.nlink() != 1 {
            return Err("the open log file has another link".into());
        }
        Ok(())
    }

    fn spawn(&self, mut command: Command, uid: u32) -> ServiceResult<Child> {
        self.check_inode(uid)?;
        Ok(command
            .stdin(Stdio::null())
            .stdout(self.file.try_clone()?)
            .stderr(self.file.try_clone()?)
            .spawn()?)
    }

    fn rotate(&self, uid: u32) -> ServiceResult<()> {
        let length = self.file.metadata()?.len();
        if length <= LOG_LIMIT {
            return Ok(());
        }
        self.check_inode(uid)?;
        let space = fstatvfs(&self.file)?;
        // Leave room for one new log segment after the temporary copy.
        if space
            .f_bavail
            .saturating_mul(space.f_frsize)
            .saturating_sub(length)
            < LOG_LIMIT
        {
            return Err("low free space for the rotation copy".into());
        }
        let name = self.path.file_name().unwrap().to_string_lossy();
        let rotated = self.path.with_file_name(format!("{name}.1"));
        let temporary = temporary(&rotated)?;
        remove_file(&temporary)?;
        let result = (|| {
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)?;
            // The appending children share the file description. Positional
            // reads leave its offset alone and stop at the sampled length.
            let mut source = PositionalReader {
                file: &self.file,
                offset: 0,
            }
            .take(length);
            let copied = io::copy(&mut source, &mut output)?;
            if copied != length {
                return Err("the log was truncated during the copy".into());
            }
            sync_file(&output)?;
            self.check_inode(uid)?;
            fs::rename(&temporary, &rotated)?;
            platform::open_dir(self.path.parent().unwrap())?.sync_all()?;
            // The exact source descriptor is checked again before truncation.
            self.check_inode(uid)?;
            self.file.set_len(0)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = remove_file(&temporary);
        }
        result
    }
}

struct PositionalReader<'a> {
    file: &'a File,
    offset: u64,
}

impl Read for PositionalReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.file.read_at(buffer, self.offset)?;
        self.offset += read as u64;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::Sandbox;
    use super::*;

    #[test]
    fn a_candidate_needs_the_installer_lease_until_it_is_verified() {
        let test = Sandbox::new("admission");
        let service = &test.service;
        let name = "1-2";
        ensure_directory(&service.generations(), service.uid).unwrap();
        let dir = service.generation(name).unwrap();
        let controller = ensure_directory(&dir, service.uid).unwrap();
        controller.try_lock().unwrap();
        let state = State {
            verified: None,
            pending: Some(Pending {
                generation: name.into(),
                previous_job: PreviousJob::Absent,
            }),
        };
        service.save_state(&state).unwrap();
        let mut admission = Admission {
            instance: service,
            name,
            gate: directory(&dir, service.uid).unwrap().unwrap(),
            committed: false,
        };
        assert!(admission.allowed().unwrap());
        controller.unlock().unwrap();
        assert!(!admission.allowed().unwrap());
        controller.try_lock().unwrap();
        service
            .save_state(&State {
                verified: Some(name.into()),
                pending: None,
            })
            .unwrap();
        controller.unlock().unwrap();
        assert!(admission.allowed().unwrap());
    }

    #[test]
    fn a_second_link_added_after_open_prevents_truncation() {
        let test = Sandbox::new("rotation");
        let path = test.service.root.join("source.log");
        fs::write(&path, b"preserve").unwrap();
        let log = Log::open(path.clone(), test.service.uid).unwrap();
        log.file.set_len(LOG_LIMIT + 1).unwrap();
        let other = test.home.join("other.log");
        fs::hard_link(path, &other).unwrap();
        assert!(log.rotate(test.service.uid).is_err());
        assert_eq!(fs::metadata(&other).unwrap().len(), LOG_LIMIT + 1);
        let mut prefix = [0; 8];
        File::open(other).unwrap().read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"preserve");
    }
}
