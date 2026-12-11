//! Selects the generation and supervises its RPC child and Beacon launcher.

use std::{
    io::{PipeWriter, pipe},
    os::unix::process::CommandExt,
    process::{Child, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
};

use litepulse::disk::{DiskGuard, DiskLimits, DiskUsage, POLL_INTERVAL};
use rustix::{
    fs::{fcntl_getfl, fcntl_setfl, fstatvfs},
    process::{Pid, Signal, kill_process},
};
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    flag,
};

use super::*;

const PEER_FILE: &str = "beacon-peers.txt";

pub(super) fn beacon_launcher() -> ServiceResult<String> {
    const ASSIGNMENT: &str = "\nPEERS=$DATADIR/known-peers.txt\n";
    // Reuse all of the stock policy, including its pacing and one-shot FRESH
    // flag. On macOS the cache lives outside the shared Beacon store.
    let (before, after) = LAUNCHER
        .split_once(ASSIGNMENT)
        .ok_or("The Beacon launcher changed its peer cache assignment")?;
    if after.contains(ASSIGNMENT) {
        return Err("The Beacon launcher assigns the peer cache more than once".into());
    }
    Ok(format!("{before}\nPEERS=${{LH_PEERS_FILE:?}}\n{after}"))
}

pub(super) fn main(root: &Path, seed: &str) -> ServiceResult<i32> {
    let instance = Instance::current(Instant::now() + BEACON_DEADLINE)?;
    if instance.root != root || !valid_generation(seed) {
        return Err("The LaunchAgent must run a generation of the fixed account root".into());
    }
    let cancelled = Arc::new(AtomicBool::new(false));
    flag::register(SIGTERM, Arc::clone(&cancelled))?;
    flag::register(SIGINT, Arc::clone(&cancelled))?;
    let lease = regular(&root.join(RUN_LEASE), instance.uid, OFlags::RDWR)?
        .ok_or("The supervisor lease is missing")?;
    // Do not wait behind a controller withdrawing or deleting this job.
    lease.try_lock()?;
    let named = regular(&root.join(RUN_LEASE), instance.uid, OFlags::RDWR)?
        .ok_or("The supervisor lease was removed")?;
    same_inode(&lease, &named)?;
    if instance.root_kind()? != RootKind::Current
        || !instance.owned_plist(LABEL)?
        || instance
            .root
            .join(platform::PURGE_DIR)
            .symlink_metadata()
            .is_ok()
    {
        return Err("The LitePulse LaunchAgent was withdrawn".into());
    }
    if env::current_exe()? != instance.layout(&instance.generation(seed)?).executable {
        return Err("The supervisor did not enter through an installed generation".into());
    }
    let Some(name) = selected_generation(&instance)? else {
        // Only an interrupted first install can have no verified fallback.
        return Ok(0);
    };
    let generation = instance.generation(&name)?;
    let layout = instance.layout(&generation);
    if cancelled.load(Ordering::Relaxed) {
        return Ok(0);
    }
    if name != seed {
        regular(&layout.executable, instance.uid, OFlags::RDONLY)?
            .ok_or("The selected supervisor executable is missing")?;
        // A login can enter through the still-linked trial after an installer
        // crash. Select from the record again in the verified executable.
        // The lease is CLOEXEC. Its successor must acquire it before admission.
        return Err(Command::new(&layout.executable)
            .args(["service", "--supervise"])
            .arg(root)
            .arg(name)
            .exec()
            .into());
    }
    let mut admission = Admission {
        instance: &instance,
        name: &name,
        gate: directory(&generation, instance.uid)?.ok_or("The generation was removed")?,
        committed: false,
    };
    for path in [layout.lighthouse(), layout.launcher()] {
        regular(&path, instance.uid, OFlags::RDONLY)?
            .ok_or("The Beacon program or launcher is missing")?;
    }
    regular(&layout.secret(), instance.uid, OFlags::RDONLY)?
        .filter(|secret| {
            secret
                .metadata()
                .is_ok_and(|info| info.mode() & 0o777 == 0o600)
        })
        .ok_or("The Engine JWT file is missing or its mode is not 0600")?;
    platform::store_directory(root, &instance.store(), instance.uid)?
        .ok_or("The Beacon store is missing")?;
    let saved = instance.generation_record(&name)?;
    let peers = prepare_peer_cache(&instance)?;
    let [rpc_log, beacon_log, supervisor_log] = instance
        .log_paths()
        .map(|path| Log::start(path, instance.uid));
    let disk = DiskGuard::new(
        instance.data().join("litepulse"),
        vec![instance.store()],
        DiskLimits::default(),
    )?;
    let mut stack = Stack {
        instance: &instance,
        lease: &lease,
        layout,
        saved,
        peers,
        cancelled,
        disk: Arc::new(disk),
        rpc_log: rpc_log?,
        beacon_log: beacon_log?,
        supervisor_log: supervisor_log?,
        rpc: None,
        launcher: None,
    };
    fcntl_setfl(
        &stack.supervisor_log,
        fcntl_getfl(&stack.supervisor_log)? | OFlags::NONBLOCK,
    )?;
    let result = stack.run(&mut admission, &generation.join(SERVING));
    let stopped = stack.stop_pair();
    if let Err(error) = &result {
        stack.note(&error.to_string());
    }
    // launchd tears down the job's process group if a child cannot be reaped.
    stopped?;
    result
}

fn lease_held(gate: &File) -> io::Result<bool> {
    match gate.try_lock() {
        Ok(()) => {
            gate.unlock()?;
            Ok(false)
        }
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

fn selected_generation(instance: &Instance) -> ServiceResult<Option<String>> {
    let state = instance.state()?;
    if let Some(pending) = state.pending {
        if let Some(gate) = directory(&instance.generation(&pending.generation)?, instance.uid)?
            && lease_held(&gate)?
        {
            return Ok(Some(pending.generation));
        }
        // The installer publishes the commit record before releasing its lease.
        return Ok(instance.state()?.verified);
    }
    Ok(state.verified)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AdmissionMode {
    Verified,
    Fallback,
    Trial,
}

struct Admission<'a> {
    instance: &'a Instance,
    name: &'a str,
    gate: File,
    committed: bool,
}

impl Admission<'_> {
    fn mode(&mut self) -> ServiceResult<AdmissionMode> {
        if self.committed {
            return Ok(AdmissionMode::Verified);
        }
        // Read after sampling the lease, so release after commit cannot hide
        // the new verified record. A running verified supervisor holds the
        // runtime lease and the next installer must acquire it to set pending.
        let installer_alive = lease_held(&self.gate)?;
        let state = self.instance.state()?;
        if state.verified.as_deref() == Some(self.name) {
            self.committed = state.pending.is_none() && !installer_alive;
            return Ok(if self.committed {
                AdmissionMode::Verified
            } else {
                AdmissionMode::Fallback
            });
        }
        if installer_alive
            && state
                .pending
                .is_some_and(|pending| pending.generation == self.name)
        {
            return Ok(AdmissionMode::Trial);
        }
        Err("Activation lease ended before commit; restarting from the verified generation".into())
    }
}

fn saved_peers(file: File) -> io::Result<Option<Vec<u8>>> {
    // The launcher passes the cached addresses as command arguments. A cache
    // that exhausts Darwin's argument space cannot have come from a usable run.
    let mut bytes = Vec::new();
    file.take(platform::DARWIN_ARG_MAX as u64)
        .read_to_end(&mut bytes)?;
    let valid = bytes.len() < platform::DARWIN_ARG_MAX
        && std::str::from_utf8(&bytes).is_ok_and(|text| {
            text.lines().all(|line| {
                line.split_once(' ').is_some_and(|(peer, address)| {
                    !peer.is_empty()
                        && peer.bytes().all(|byte| byte.is_ascii_alphanumeric())
                        && address.starts_with('/')
                        && address
                            .bytes()
                            .all(|byte| byte.is_ascii_graphic() && !b",*?[".contains(&byte))
                })
            })
        });
    Ok(valid.then_some(bytes))
}

fn prepare_peer_cache(instance: &Instance) -> ServiceResult<PathBuf> {
    let path = instance.data().join(PEER_FILE);
    // Stock save_peers writes this staging name before replacing the cache.
    regular(
        &path.with_file_name(format!("{PEER_FILE}.tmp")),
        instance.uid,
        OFlags::RDONLY,
    )?;
    if let Some(cache) = regular(&path, instance.uid, OFlags::RDONLY)? {
        if saved_peers(cache)?.is_none() {
            write_atomic(&path, b"")?;
        }
    } else if let Some(old) = regular(
        &instance.store().join("known-peers.txt"),
        instance.uid,
        OFlags::RDONLY,
    )? && let Some(bytes) = saved_peers(old)?
    {
        write_atomic(&path, &bytes)?;
    }
    Ok(path)
}

struct Stack<'a> {
    instance: &'a Instance,
    lease: &'a File,
    layout: Layout,
    saved: SavedRecord,
    peers: PathBuf,
    cancelled: Arc<AtomicBool>,
    disk: Arc<DiskGuard>,
    rpc_log: PipeWriter,
    beacon_log: PipeWriter,
    supervisor_log: PipeWriter,
    rpc: Option<Child>,
    launcher: Option<Child>,
}

struct Sample {
    task: JoinHandle<Result<DiskUsage, String>>,
    reopened: Option<u32>,
}

impl Stack<'_> {
    fn run(&mut self, admission: &mut Admission<'_>, acknowledgment: &Path) -> ServiceResult<i32> {
        let marker = self.instance.data().join(BEACON_RECHECKPOINT);
        while !self.cancelled.load(Ordering::Relaxed) {
            let mode = admission.mode()?;
            let usage = self.disk.measure()?;
            self.check_execution(usage)?;
            let over = usage.watched > self.budget();
            let prior_attempt = regular(&marker, self.instance.uid, OFlags::RDONLY)?.is_some();
            if over && mode == AdmissionMode::Trial {
                return Err(
                    "The Beacon store exceeds the trial budget. The verified store was kept".into(),
                );
            }
            let recheckpoint = over && mode == AdmissionMode::Verified;
            if recheckpoint && prior_attempt {
                self.budget_blocked();
                return Ok(0);
            }
            if !self.start_pair(admission, recheckpoint, &marker)? {
                return Ok(0);
            }
            if !self.monitor(
                admission,
                acknowledgment,
                &marker,
                recheckpoint || prior_attempt,
            )? {
                return Ok(0);
            }
            self.stop_pair()?;
        }
        Ok(0)
    }

    /// True requests maintenance after both children stop. Scans run off the
    /// supervision loop so a slow volume cannot delay either child's TERM.
    fn monitor(
        &mut self,
        admission: &mut Admission<'_>,
        acknowledgment: &Path,
        marker: &Path,
        mut attempted: bool,
    ) -> ServiceResult<bool> {
        let mut next_sample = Instant::now() + POLL_INTERVAL;
        let mut sample: Option<Sample> = None;
        let mut acknowledged = None;
        let mut rebuilding: Option<Instant> = None;
        let mut clear_attempt: Option<JoinHandle<io::Result<()>>> = None;
        while !self.cancelled.load(Ordering::Relaxed) {
            let mode = admission.mode()?;
            for (program, child) in [
                ("LitePulse", &mut self.rpc),
                ("Lighthouse launcher", &mut self.launcher),
            ] {
                if let Some(exit) = exited(child)? {
                    return Err(format!(
                        "{program} exited ({exit}); launchd will restart the stack"
                    )
                    .into());
                }
            }
            if mode == AdmissionMode::Trial {
                self.acknowledge(admission, acknowledgment, &mut acknowledged)?;
            }
            if attempted && mode == AdmissionMode::Verified && rebuilding.is_none() {
                rebuilding = Some(
                    Instant::now()
                        .checked_add(self.saved.startup_wait)
                        .ok_or("Invalid saved startup wait")?,
                );
            }
            if rebuilding.is_some_and(|deadline| remaining(deadline).is_err()) {
                self.budget_blocked();
                return Ok(false);
            }
            if sample
                .as_ref()
                .is_some_and(|sample| sample.task.is_finished())
            {
                let Sample { task, reopened } = sample.take().unwrap();
                let usage = task
                    .join()
                    .map_err(|_| "Beacon store accounting stopped")??;
                self.check_execution(usage)?;
                let over = usage.watched > self.budget();
                if let Some(deadline) = rebuilding {
                    if reopened.is_some()
                        && tolerate_timeout(
                            self.beacon_pid(deadline.min(Instant::now() + BEACON_DEADLINE)),
                        )? == reopened
                    {
                        if remaining(deadline).is_err() || over {
                            self.budget_blocked();
                            return Ok(false);
                        }
                        let marker = marker.to_path_buf();
                        clear_attempt =
                            Some(thread::Builder::new().spawn(move || remove_file(&marker))?);
                        attempted = false;
                        rebuilding = None;
                    }
                } else if over {
                    match mode {
                        AdmissionMode::Trial => {
                            return Err("The Beacon store grew above the trial budget".into());
                        }
                        AdmissionMode::Verified => return Ok(true),
                        AdmissionMode::Fallback => (),
                    }
                }
            }
            if clear_attempt
                .as_ref()
                .is_some_and(|task| task.is_finished())
            {
                clear_attempt
                    .take()
                    .unwrap()
                    .join()
                    .map_err(|_| "Beacon attempt record cleanup stopped")??;
            }
            if sample.is_none() && clear_attempt.is_none() {
                if let Some(deadline) = rebuilding {
                    // Measure after the same Lighthouse process has reopened
                    // the store and serves a non-optimistic, synced head.
                    let until = deadline.min(Instant::now() + BEACON_DEADLINE);
                    if let Some(pid) = self.usable_beacon(until)? {
                        sample = Some(self.sample(Some(pid))?);
                    }
                } else if Instant::now() >= next_sample {
                    sample = Some(self.sample(None)?);
                    next_sample = Instant::now() + POLL_INTERVAL;
                }
            }
            thread::sleep(UNLOAD_POLL);
        }
        Ok(false)
    }

    fn sample(&self, reopened: Option<u32>) -> io::Result<Sample> {
        let disk = Arc::clone(&self.disk);
        let task = thread::Builder::new()
            .spawn(move || disk.measure().map_err(|error| error.to_string()))?;
        Ok(Sample { task, reopened })
    }

    fn check_execution(&self, usage: DiskUsage) -> ServiceResult<()> {
        if usage.execution > DEFAULT_EXECUTION_LIMIT {
            return Err(format!(
                "Execution data uses {} bytes and exceeds its {} byte limit",
                usage.execution, DEFAULT_EXECUTION_LIMIT
            )
            .into());
        }
        Ok(())
    }

    fn budget(&self) -> u64 {
        self.saved.beacon_budget_mib * MIB
    }

    fn note(&self, text: &str) {
        let _ =
            (&self.supervisor_log).write_all(format!("litepulse supervisor: {text}\n").as_bytes());
    }

    fn budget_blocked(&self) {
        self.note(&format!("Beacon re-checkpoint did not produce a usable store within {} bytes and {} seconds. Move retained files out of {} and run service start.", self.budget(), self.saved.startup_wait.as_secs(), self.instance.store().display()));
    }

    fn start_pair(
        &mut self,
        admission: &mut Admission<'_>,
        recheckpoint: bool,
        marker: &Path,
    ) -> ServiceResult<bool> {
        if recheckpoint {
            let named = regular(
                &self.instance.root.join(RUN_LEASE),
                self.instance.uid,
                OFlags::RDONLY,
            )?
            .ok_or("The supervisor lease was removed before re-checkpointing")?;
            same_inode(self.lease, &named)?;
            if self.instance.root_kind()? != RootKind::Current {
                return Err("The LitePulse root changed before re-checkpointing".into());
            }
            // Flush the visible verified record's directory before touching the
            // store, including if the installer exited during its final sync.
            platform::open_dir(&self.instance.root)?.sync_all()?;
            platform::check_recheckpoint(
                &self.instance.root,
                &self.instance.store(),
                self.instance.uid,
            )?;
            if self.cancelled.load(Ordering::Relaxed) {
                return Ok(false);
            }
            // This record must be durable before Lighthouse can purge. An
            // unclean exit at this boundary leaves an uncertain attempt.
            write_atomic(marker, b"Beacon re-checkpoint admitted\n")?;
        }
        let launcher = self.beacon_command(recheckpoint);
        admission.mode()?;
        if self.cancelled.load(Ordering::Relaxed) {
            if recheckpoint {
                remove_file(marker)?;
            }
            return Ok(false);
        }
        match spawn(launcher, &self.beacon_log) {
            Ok(child) => self.launcher = Some(child),
            Err(error) => {
                if recheckpoint {
                    remove_file(marker)?;
                }
                return Err(error.into());
            }
        }
        if self.cancelled.load(Ordering::Relaxed) {
            return Ok(false);
        }
        admission.mode()?;
        self.rpc = Some(spawn(
            rpc_command(&self.layout, &self.saved),
            &self.rpc_log,
        )?);
        Ok(true)
    }

    fn beacon_command(&self, recheckpoint: bool) -> Command {
        let record = &self.saved.record;
        let (network, checkpoint) = record.consensus();
        let mut command = Command::new("/bin/sh");
        command
            .arg(self.layout.launcher())
            .env_clear()
            .env("PATH", SYSTEM_PATH)
            .env("LH_BINARY", self.layout.lighthouse())
            .env("LH_DATADIR", self.instance.store())
            .env("LH_PEERS_FILE", &self.peers)
            .env("LH_NETWORK", network)
            .env("LH_CHECKPOINT_URL", checkpoint)
            .env(
                "LH_EXECUTION_ENDPOINT",
                format!("http://127.0.0.1:{}", record.engine_port),
            )
            .env("LH_JWT", self.instance.secret())
            .env("LH_HTTP_ADDRESS", "127.0.0.1")
            .env("LH_HTTP_PORT", record.beacon_port.to_string())
            .env("LH_P2P_PORT", record.p2p_port.to_string())
            .env("LH_DB_BUDGET_MB", "0")
            .env("CL_TARGET_PEERS", LIGHTHOUSE_TARGET_PEERS)
            .env("FEE_RECIPIENT", PROBE_ADDRESS)
            .env(
                "LIGHTHOUSE_EXTRA_FLAGS",
                format!("{LIGHTHOUSE_NO_DEPOSITS} --disable-upnp --disable-enr-auto-update"),
            )
            .env(
                "LH_FRESH_START",
                if recheckpoint { "true" } else { "false" },
            );
        command
    }

    fn beacon_pid(&self, deadline: Instant) -> ServiceResult<Option<u32>> {
        listener(
            (Ipv4Addr::LOCALHOST, self.saved.record.beacon_port).into(),
            self.launcher.as_ref().unwrap().id(),
            &self.layout.lighthouse(),
            deadline,
        )
    }

    fn usable_beacon(&self, deadline: Instant) -> ServiceResult<Option<u32>> {
        let observation = (|| {
            let Some(pid) = self.beacon_pid(deadline)? else {
                return Ok(None);
            };
            let beacon = Beacon::new(&self.saved.record.beacon_url(), BEACON_BYTES)?;
            let usable = beacon
                .syncing(deadline)
                .is_ok_and(|sync| !sync.is_syncing && !sync.is_optimistic);
            Ok((usable && self.beacon_pid(deadline)? == Some(pid)).then_some(pid))
        })();
        tolerate_timeout(observation)
    }

    fn acknowledge(
        &mut self,
        admission: &mut Admission<'_>,
        path: &Path,
        acknowledged: &mut Option<ServingPair>,
    ) -> ServiceResult<()> {
        let deadline = Instant::now() + BEACON_DEADLINE;
        let rpc = self.rpc.as_ref().unwrap().id();
        let launcher = self.launcher.as_ref().unwrap().id();
        let observe = || {
            ServingPair::observe(
                &self.saved.record,
                &self.layout,
                std::process::id(),
                launcher,
                deadline,
            )
        };
        let observation = (|| {
            let Some(pair) = observe()? else {
                return Ok(None);
            };
            if pair.rpc != rpc
                || Some(pair) == *acknowledged
                || readiness_until(self.saved.record.listen, deadline).is_err()
                || Beacon::new(&self.saved.record.beacon_url(), BEACON_BYTES)?
                    .syncing(deadline)
                    .is_err()
            {
                return Ok(None);
            }
            Ok((observe()? == Some(pair)).then_some(pair))
        })();
        if let Some(pair) = tolerate_timeout(observation)?
            && !self.cancelled.load(Ordering::Relaxed)
            && admission.mode()? == AdmissionMode::Trial
            && self.rpc.as_mut().unwrap().try_wait()?.is_none()
            && self.launcher.as_mut().unwrap().try_wait()?.is_none()
            && remaining(deadline).is_ok()
        {
            write_atomic(path, &serde_json::to_vec(&pair)?)?;
            *acknowledged = Some(pair);
        }
        Ok(())
    }

    fn stop_pair(&mut self) -> ServiceResult<()> {
        let now = Instant::now();
        // Both receive TERM before waiting for either, with parallel grace periods.
        let rpc = terminate(&mut self.rpc);
        let beacon = terminate(&mut self.launcher);
        let rpc_wait = reap(&mut self.rpc, now + RPC_GRACE);
        let beacon_wait = reap(&mut self.launcher, now + BEACON_GRACE);
        rpc.and(beacon).and(rpc_wait).and(beacon_wait)?;
        Ok(())
    }
}

fn tolerate_timeout<T>(result: ServiceResult<Option<T>>) -> ServiceResult<Option<T>> {
    match result {
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut) =>
        {
            Ok(None)
        }
        other => other,
    }
}

fn spawn(mut command: Command, log: &PipeWriter) -> io::Result<Child> {
    command
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log.try_clone()?)
        .spawn()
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
    if exited(process)?.is_some() {
        return Err(io::Error::other(
            "A child already exited; launchd must reap the job's descendants",
        ));
    }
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
    while let Some(child) = process.as_mut() {
        if let Some(status) = child.try_wait()? {
            *process = None;
            if !status.success() && status.code().is_none() {
                return Err(io::Error::other(
                    "A child died by signal; launchd must reap the job's descendants",
                ));
            }
            return Ok(());
        }
        if let Ok(left) = remaining(deadline) {
            thread::sleep(UNLOAD_POLL.min(left));
        } else {
            child.kill()?;
            thread::sleep(UNLOAD_POLL);
            exited(process)?;
            return Err(io::Error::other(
                "A child needed SIGKILL; launchd must reap the job's descendants",
            ));
        }
    }
    Ok(())
}

const LOG_PAUSED: &[u8] = b"\nlitepulse: log output paused because free space is low\n";

struct Log {
    path: PathBuf,
    file: File,
    uid: u32,
    paused: bool,
}

impl Log {
    fn open(path: PathBuf, uid: u32) -> io::Result<Self> {
        let file = match regular(&path, uid, OFlags::WRONLY | OFlags::APPEND)? {
            Some(file) => file,
            None => OpenOptions::new()
                .append(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?,
        };
        Ok(Self {
            path,
            file,
            uid,
            paused: false,
        })
    }

    fn start(path: PathBuf, uid: u32) -> io::Result<PipeWriter> {
        let mut log = Self::open(path, uid)?;
        let (mut reader, writer) = pipe()?;
        thread::Builder::new().spawn(move || {
            let mut buffer = [0; SERVICE_IO_BUFFER];
            let mut failed = false;
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) if !failed => {
                        if let Err(error) = log.append(&buffer[..n]) {
                            eprintln!("litepulse: stopped writing {}: {error}", log.path.display());
                            failed = true;
                        }
                    }
                    Ok(_) => (),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                    Err(_) => break,
                }
            }
        })?;
        Ok(writer)
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let space = fstatvfs(&self.file)?;
        self.append_at_space(bytes, space.f_bavail.saturating_mul(space.f_frsize))
    }

    fn append_at_space(&mut self, bytes: &[u8], free: u64) -> io::Result<()> {
        let info = self.file.metadata()?;
        if info.nlink() != 1 {
            return Err(io::Error::other("The log has another link"));
        }
        let length = info.len();
        // Stop growth while the volume has less than one segment free. The
        // segment always reserves the bytes needed for its pause diagnostic.
        if free < LOG_LIMIT {
            if !self.paused {
                self.paused = true;
                eprintln!("litepulse: log output paused for {}", self.path.display());
                if length <= LOG_LIMIT - LOG_PAUSED.len() as u64 {
                    self.file.write_all(LOG_PAUSED)?;
                }
            }
            return Ok(());
        }
        self.paused = false;
        if length.saturating_add((bytes.len() + LOG_PAUSED.len()) as u64) > LOG_LIMIT {
            self.rotate()?;
        }
        self.file.write_all(bytes)
    }

    fn rotate(&mut self) -> io::Result<()> {
        let named = regular(&self.path, self.uid, OFlags::RDONLY)?
            .ok_or_else(|| io::Error::other("Log file was moved"))?;
        same_inode(&self.file, &named)?;
        let name = self.path.file_name().unwrap().to_string_lossy();
        let archive = self.path.with_file_name(format!("{name}.1"));
        fs::rename(&self.path, archive)?;
        *self = Self::open(self.path.clone(), self.uid)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::Sandbox;
    use super::*;

    #[test]
    fn login_selects_a_trial_only_with_its_lease() {
        let test = Sandbox::new("admission");
        let service = &test.service;
        let (verified, trial) = ("1-1", "2-2");
        ensure_directory(&service.generations(), service.uid).unwrap();
        let prior = ensure_directory(&service.generation(verified).unwrap(), service.uid).unwrap();
        let dir = service.generation(trial).unwrap();
        let controller = ensure_directory(&dir, service.uid).unwrap();
        controller.try_lock().unwrap();
        service
            .save_state(&State {
                verified: Some(verified.into()),
                pending: Some(Pending {
                    generation: trial.into(),
                    previous_job: PreviousJob::Loaded,
                }),
            })
            .unwrap();
        let mut prior = Admission {
            instance: service,
            name: verified,
            gate: prior,
            committed: false,
        };
        let mut candidate = Admission {
            instance: service,
            name: trial,
            gate: directory(&dir, service.uid).unwrap().unwrap(),
            committed: false,
        };
        assert_eq!(
            selected_generation(service).unwrap().as_deref(),
            Some(trial)
        );
        assert_eq!(candidate.mode().unwrap(), AdmissionMode::Trial);
        assert_eq!(prior.mode().unwrap(), AdmissionMode::Fallback);
        controller.unlock().unwrap();
        assert_eq!(
            selected_generation(service).unwrap().as_deref(),
            Some(verified)
        );
        assert!(candidate.mode().is_err());
        controller.try_lock().unwrap();
        service
            .save_state(&State {
                verified: Some(trial.into()),
                pending: None,
            })
            .unwrap();
        assert_eq!(candidate.mode().unwrap(), AdmissionMode::Fallback);
        controller.unlock().unwrap();
        assert_eq!(candidate.mode().unwrap(), AdmissionMode::Verified);
    }

    #[test]
    fn low_space_records_one_pause_and_preserves_the_segment_budget() {
        let test = Sandbox::new("log-space");
        let path = test.service.root.join("source.log");
        let mut log = Log::open(path.clone(), test.service.uid).unwrap();
        log.append_at_space(b"before", LOG_LIMIT).unwrap();
        log.append_at_space(b"dropped", LOG_LIMIT - 1).unwrap();
        log.append_at_space(b"also dropped", LOG_LIMIT - 1).unwrap();
        assert_eq!(
            fs::read(&path).unwrap(),
            [b"before".as_slice(), LOG_PAUSED].concat()
        );
        log.file
            .set_len(LOG_LIMIT - LOG_PAUSED.len() as u64)
            .unwrap();
        log.append_at_space(b"new segment", LOG_LIMIT).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new segment");
        assert!(
            fs::metadata(path.with_file_name("source.log.1"))
                .unwrap()
                .len()
                <= LOG_LIMIT
        );
    }

    #[test]
    fn a_second_link_prevents_writes_and_rotation() {
        let test = Sandbox::new("rotation");
        let path = test.service.root.join("source.log");
        fs::write(&path, b"preserve").unwrap();
        let mut log = Log::open(path.clone(), test.service.uid).unwrap();
        let other = test.home.join("other.log");
        fs::hard_link(path, &other).unwrap();
        assert!(log.append_at_space(b"touch", LOG_LIMIT).is_err());
        assert!(log.rotate().is_err());
        assert_eq!(fs::read(other).unwrap(), b"preserve");
    }
}
