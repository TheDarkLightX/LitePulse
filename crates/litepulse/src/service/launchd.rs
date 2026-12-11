//! The per-user macOS installation has one root and one LaunchAgent.
//! state.json is the commit record. The launcher enters through a complete
//! generation, then the supervisor selects the verified or leased generation.

mod platform;
mod supervisor;

use std::{
    fs::{DirBuilder, File, OpenOptions, TryLockError},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    process::Output,
    time::{SystemTime, UNIX_EPOCH},
};

use litepulse::disk::{DEFAULT_EXECUTION_LIMIT, DEFAULT_TOTAL_LIMIT};
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};

use super::*;
use platform::{
    directory, ensure_directory, output_until, read_text, regular, remaining, remove_file,
    run_until, sync_file, write_atomic,
};

const LABEL: &str = "io.github.thedarklightx.litepulse";
const LEGACY_RPC: &str = "io.github.thedarklightx.litepulse.rpc";
const LEGACY_BEACON: &str = "io.github.thedarklightx.litepulse.beacon";
const MARKER: &str = "<!-- Managed by LitePulse. -->";
const LEGACY_MARKER: &str = "<!-- Written by LitePulse's launchd installer. -->";
const ROOT_MARKER: &str = ".litepulse-launchd";
const ROOT_ID: &str = "io.github.thedarklightx.litepulse\nstate.json\n";
const STATE: &str = "state.json";
const GENERATIONS: &str = "generations";
const CURRENT: &str = "current";
const RECORD: &str = "service.json";
const LAUNCH_SCRIPT: &str = "launch-agent.sh";
const LAUNCHER_SCRIPT: &str = include_str!("../../../../deploy/macos/launch-agent.sh");
// Check the path before opening the script. launchctl print represents each
// argument on a separate line, so this argument has no newlines.
const LAUNCH_GUARD: &str = r#"root=${1%/*}; [ "$(CDPATH= cd -P "$root" && pwd -P)" = "$root" ] && [ -f "$1" ] && [ ! -L "$1" ] && exec /bin/sh "$1""#;
const RUN_LEASE: &str = ".supervisor.lock";
const SERVING: &str = "serving.json";
const BEACON_RECHECKPOINT: &str = ".beacon-recheckpoint";
const LIGHTHOUSE_BUILD: &str = "Lighthouse-Pulse/v2.5.1-e671e9d";
const NOT_INSTALLED: &str = "LitePulse has no LaunchAgent installation here";
const LEGACY: &str = "This root uses an unreleased layout. Run `litepulse service uninstall --purge`     with the new binary to remove the earlier agents, programs and data, then install again.";
const LAUNCHCTL: &str = "/bin/launchctl";
const LSOF: &str = "/usr/sbin/lsof";
const SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Match the incumbent execution peer's dial history between process starts.
const THROTTLE_SECONDS: u64 = 35;
/// Two application shutdown windows: one to drain and one to reap.
const RPC_GRACE: Duration = litepulse::runtime::SHUTDOWN_GRACE.saturating_mul(2);
/// deploy/docker-compose.yml, lighthouse stop_grace_period.
const BEACON_GRACE: Duration = Duration::from_secs(180);
/// launchd.plist(5) expresses ExitTimeOut in whole seconds. Poll at that resolution.
const UNLOAD_POLL: Duration = Duration::from_secs(1);
/// Allow the longest child's stop, one in-flight serving observation, one
/// observation of the stop flag and one observation of forced exit.
const EXIT_SECONDS: u64 =
    BEACON_GRACE.as_secs() + BEACON_DEADLINE.as_secs() + 2 * UNLOAD_POLL.as_secs();
/// A second ExitTimeOut lets launchd reap a job after forced termination.
const UNLOAD_LIMIT: Duration = Duration::from_secs(2 * EXIT_SECONDS);
/// Reopening a warm store gets the Compose shutdown window until native
/// startup has been measured. Both install paths accept --startup-wait.
const STARTUP_WAIT: Duration = BEACON_GRACE;
const STARTUP_WAIT_FLAG: &str = "--startup-wait";

/// Match the Compose stack's Lighthouse budget, measured in logical MiB.
const DEFAULT_BEACON_BUDGET_MIB: u64 = 2000;
const MIB: u64 = 1 << 20;
/// Reserve room for one more budget's worth of Lighthouse growth between
/// scans, even with a full execution store. LitePulse still enforces its
/// hard limit independently of this sampled maintenance check.
const BEACON_BUDGET_MAX_MIB: u64 = (DEFAULT_TOTAL_LIMIT - DEFAULT_EXECUTION_LIMIT) / (2 * MIB);
const _: () = assert!(DEFAULT_BEACON_BUDGET_MIB <= BEACON_BUDGET_MAX_MIB);
const BEACON_BUDGET_FLAG: &str = "--beacon-db-budget-mib";
/// Lighthouse bn --logfile-max-size defaults to 200 MB. Keep the existing
/// macOS segment size, expressed in MiB, for each captured output stream.
const LOG_LIMIT: u64 = 200 * MIB;
const LOG_NAMES: [&str; 3] = ["litepulse.log", "lighthouse.log", "supervisor.log"];

const HELP: &str = "\
Usage: litepulse service COMMAND

  install [--lighthouse FILE] [--network NAME] [--listen IP:PORT]
          [--engine-port PORT] [--beacon-port PORT] [--p2p-port PORT]
          [--enable-transaction-relay | --no-transaction-relay]
          [--beacon-db-budget-mib MIB] [--startup-wait SECONDS]
          [--dry-run] [--wait [SECONDS]]
  start | stop | restart
  status [--wait [SECONDS]]
  logs [-f] [-n LINES]
  uninstall [--purge]

Install one user LaunchAgent on Apple Silicon in ~/Library/Application Support/LitePulse.
It starts Lighthouse and LitePulse at desktop login. Stop unloads the job for
this session. A fresh install needs the pinned native lighthouse-pulse binary.
RPC services bind to loopback. Transaction relay defaults to disabled.
The Beacon database is kept across restarts and re-checkpointed on budget
after activation. Every install proves that its own pair serves before
committing. --wait starts a separate verified-balance wait after commit.
Uninstall keeps data, settings and logs unless --purge is supplied.
";

type ServiceResult<T> = Result<T, Box<dyn Error>>;

pub(super) fn dispatch(command: Option<&str>, args: &[String]) -> ServiceResult<i32> {
    if matches!(command, Some("--help" | "-h")) {
        print!("{HELP}");
        return Ok(0);
    }
    if let (Some("--supervise"), [root, generation]) = (command, args) {
        return supervisor::main(Path::new(root), generation);
    }
    if env::var_os("LITEPULSE_MACOS_HOME").is_some()
        || env::var_os("LITEPULSE_MACOS_INSTANCE").is_some()
    {
        return Err("Unset LITEPULSE_MACOS_HOME and LITEPULSE_MACOS_INSTANCE. \
            Native installs use the account home and one fixed root. Use Docker for another node."
            .into());
    }
    let wait = match command {
        Some("status") => status_wait(args)?,
        Some("install" | "logs") => None,
        Some("start" | "stop" | "restart" | "uninstall") if args.is_empty() => None,
        Some("uninstall") if args == ["--purge"] => None,
        _ => return Err(HELP.into()),
    };
    let deadline = wait_deadline(wait)?;
    let instance = Instance::current(deadline.unwrap_or_else(control_deadline))?;
    if command == Some("uninstall") && args == ["--purge"] {
        return instance.purge();
    }

    if command == Some("install") {
        return instance.install_command(args);
    }
    let lock = instance
        .lock(false, deadline.unwrap_or_else(control_deadline))?
        .ok_or(NOT_INSTALLED)?;
    match instance.root_kind()? {
        RootKind::Current => (),
        RootKind::Legacy => return Err(LEGACY.into()),
        RootKind::Empty => return Err(NOT_INSTALLED.into()),
    }
    match command {
        Some("status") => {
            let saved = instance.installed(&instance.state()?)?;
            drop(lock);
            println!(
                "Configured transaction relay: {}",
                relay_status(saved.transaction_relay)
            );
            instance.status(&saved.record, wait, deadline)
        }
        Some("start" | "stop" | "restart") => {
            let action = command.unwrap();
            if action != "stop" {
                instance.installed(&instance.state()?)?;
            }
            let until = control_deadline();
            instance.check_domain(until)?;
            if action != "start" {
                instance.unload(LABEL, until)?;
            }
            if action != "stop" {
                instance.start(Instant::now() + STARTUP_WAIT, true)?;
            }
            Ok(0)
        }
        Some("logs") => {
            let mut tail = instance.logs(args)?;
            drop(lock);
            Ok(tail.status()?.code().unwrap_or(1))
        }
        Some("uninstall") => instance.uninstall(&instance.state()?),
        _ => Err(HELP.into()),
    }
}

fn control_deadline() -> Instant {
    Instant::now() + UNLOAD_LIMIT
}

fn wait_deadline(wait: Option<WaitLimit>) -> ServiceResult<Option<Instant>> {
    wait.and_then(|WaitLimit(limit)| limit)
        .map(|limit| {
            if limit.is_zero() {
                return Err("--wait needs a positive number of seconds".into());
            }
            Instant::now()
                .checked_add(limit)
                .ok_or("--wait exceeds the system clock".into())
        })
        .transpose()
}

fn relay_status(enabled: bool) -> &'static str {
    if enabled { "enabled" } else { "disabled" }
}

fn check_budget(mib: u64) -> ServiceResult<u64> {
    if (1..=BEACON_BUDGET_MAX_MIB).contains(&mib) {
        Ok(mib)
    } else {
        Err(format!(
            "{BEACON_BUDGET_FLAG} needs 1 to {BEACON_BUDGET_MAX_MIB} MiB to leave room              for the execution store and Beacon growth between samples"
        ).into())
    }
}

fn startup_wait(seconds: u64) -> ServiceResult<Duration> {
    let wait = Duration::from_secs(seconds);
    if wait.is_zero() || Instant::now().checked_add(wait).is_none() {
        return Err(
            format!("{STARTUP_WAIT_FLAG} needs a positive time this clock can reach").into(),
        );
    }
    Ok(wait)
}

#[derive(Default)]
struct Options {
    beacon_budget_mib: Option<u64>,
    startup_wait: Option<Duration>,
}

fn take_options(args: &[String]) -> ServiceResult<(Vec<String>, Options)> {
    let mut rest = Vec::new();
    let mut options = Options::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let flag = arg.as_str();
        if flag != BEACON_BUDGET_FLAG && flag != STARTUP_WAIT_FLAG {
            rest.push(arg.clone());
            continue;
        }
        let value: u64 = args
            .next()
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| format!("{flag} needs a whole number"))?;
        let once = || format!("Give {flag} once");
        if flag == BEACON_BUDGET_FLAG {
            if options.beacon_budget_mib.is_some() {
                return Err(once().into());
            }
            options.beacon_budget_mib = Some(check_budget(value)?);
        } else {
            if options.startup_wait.is_some() {
                return Err(once().into());
            }
            options.startup_wait = Some(startup_wait(value)?);
        }
    }
    Ok((rest, options))
}

fn valid_generation(name: &str) -> bool {
    name.split_once('-').is_some_and(|(time, pid)| {
        time.parse::<u128>().is_ok()
            && pid.parse::<u32>().is_ok()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'-')
    })
}

fn new_generation() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{nanos}-{}", std::process::id())
}

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

struct SavedRecord {
    record: Record,
    transaction_relay: bool,
    beacon_budget_mib: u64,
    startup_wait: Duration,
}

impl SavedRecord {
    fn read(path: &Path, uid: u32) -> ServiceResult<Option<Self>> {
        let Some(text) = read_text(path, uid)? else {
            return Ok(None);
        };
        let value: Value = serde_json::from_str(&text).map_err(|_| INVALID_RECORD)?;
        let record = Record::parse(&value).ok_or(INVALID_RECORD)?;
        record.validate(false)?;
        Ok(Some(Self {
            record,
            transaction_relay: value["transactionRelay"].as_bool().ok_or(INVALID_RECORD)?,
            beacon_budget_mib: check_budget(
                value["beaconDbBudgetMib"].as_u64().ok_or(INVALID_RECORD)?,
            )?,
            startup_wait: match value.get("startupWaitSeconds") {
                Some(seconds) => startup_wait(seconds.as_u64().ok_or(INVALID_RECORD)?)?,
                None => STARTUP_WAIT,
            },
        }))
    }

    fn json(&self) -> Value {
        let mut value = self.record.json();
        value["transactionRelay"] = json!(self.transaction_relay);
        value["beaconDbBudgetMib"] = json!(self.beacon_budget_mib);
        value["startupWaitSeconds"] = json!(self.startup_wait.as_secs());
        value
    }
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    verified: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pending: Option<Pending>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    generation: String,
    previous_job: PreviousJob,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum PreviousJob {
    Absent,
    Published,
    Loaded,
}

#[derive(PartialEq, Eq)]
enum RootKind {
    Empty,
    Legacy,
    Current,
}

struct Instance {
    library: PathBuf,
    root: PathBuf,
    units: PathBuf,
    domain: String,
    uid: u32,
}

impl Instance {
    fn current(deadline: Instant) -> ServiceResult<Self> {
        if !cfg!(target_arch = "aarch64") {
            return Err("macOS service installation requires native Apple Silicon".into());
        }
        let uid = rustix::process::geteuid().as_raw();
        if uid == 0 {
            return Err("Run the macOS installer as the desktop user".into());
        }
        let name = output_until(Command::new("/usr/bin/id").arg("-un"), deadline)?;
        if !name.status.success() {
            return Err("Cannot resolve the effective user's name".into());
        }
        let name = std::str::from_utf8(&name.stdout)?.trim();
        let home = output_until(
            Command::new("/usr/bin/dscl").args([
                ".",
                "-read",
                &format!("/Users/{name}"),
                "NFSHomeDirectory",
            ]),
            deadline,
        )?;
        let home = home
            .status
            .success()
            .then(|| parse_home(&String::from_utf8_lossy(&home.stdout)))
            .flatten()
            .ok_or("Cannot resolve the desktop account home with dscl")?;
        directory(&home, uid)?.ok_or("The account home is missing")?;
        checked_path(&home)?;
        Ok(Self::at(&home, uid))
    }

    fn at(home: &Path, uid: u32) -> Self {
        let library = home.join("Library");
        Self {
            root: library.join("Application Support/LitePulse"),
            units: library.join("LaunchAgents"),
            library,
            domain: format!("gui/{uid}"),
            uid,
        }
    }

    fn generations(&self) -> PathBuf {
        self.root.join(GENERATIONS)
    }

    fn generation(&self, name: &str) -> ServiceResult<PathBuf> {
        if !valid_generation(name) {
            return Err("Invalid generation name in LitePulse state".into());
        }
        Ok(self.generations().join(name))
    }

    fn data(&self) -> PathBuf {
        self.root.join("data")
    }

    fn secret(&self) -> PathBuf {
        self.data().join("jwt.hex")
    }

    fn store(&self) -> PathBuf {
        self.data().join("lighthouse")
    }

    fn retained_record(&self) -> PathBuf {
        self.data().join(RECORD)
    }

    fn log_directory(&self) -> PathBuf {
        self.root.join("logs")
    }

    fn log_paths(&self) -> [PathBuf; LOG_NAMES.len()] {
        LOG_NAMES.map(|name| self.log_directory().join(name))
    }

    fn layout(&self, generation: &Path) -> Layout {
        Layout {
            scope: Scope::User,
            executable: generation.join("bin/litepulse"),
            lib: generation.join("lib"),
            data: self.data(),
            units: self.units.clone(),
        }
    }

    fn plist_path(&self, label: &str) -> PathBuf {
        self.units.join(format!("{label}.plist"))
    }

    fn script_arguments(&self) -> ServiceResult<[String; 5]> {
        Ok([
            "/bin/sh".into(),
            "-c".into(),
            LAUNCH_GUARD.into(),
            LABEL.into(),
            checked_path(&self.root.join(LAUNCH_SCRIPT))?,
        ])
    }

    fn lock(&self, create: bool, deadline: Instant) -> ServiceResult<Option<File>> {
        if create {
            for dir in [
                &self.library,
                &self.library.join("Application Support"),
                &self.root,
            ] {
                ensure_directory(dir, self.uid)?;
            }
        }
        let Some(dir) = directory(&self.root, self.uid)? else {
            return Ok(None);
        };
        lock_until(&dir, deadline)?;
        let named = directory(&self.root, self.uid)?.ok_or("LitePulse root was removed; retry")?;
        same_inode(&dir, &named)?;
        Ok(Some(dir))
    }

    fn root_kind(&self) -> ServiceResult<RootKind> {
        match read_text(&self.root.join(ROOT_MARKER), self.uid)?.as_deref() {
            Some(ROOT_ID) => Ok(RootKind::Current),
            Some(LABEL) => Ok(RootKind::Legacy),
            None => Ok(RootKind::Empty),
            _ => Err(format!(
                "{} is not a LitePulse-managed directory",
                self.root.display()
            )
            .into()),
        }
    }

    fn claim_root(&self, root: &File) -> ServiceResult<()> {
        let marker = self.root.join(ROOT_MARKER);
        self.check_unclaimed_root()?;
        write_atomic(&marker, ROOT_ID.as_bytes())?;
        root.sync_all()?;
        Ok(())
    }

    fn check_unclaimed_root(&self) -> ServiceResult<()> {
        // An interrupted first marker write can leave only its reserved temporary file.
        let temp = temporary(&self.root.join(ROOT_MARKER))?;
        for entry in fs::read_dir(&self.root)? {
            if entry?.path() != temp || regular(&temp, self.uid, OFlags::RDONLY)?.is_none() {
                return Err(
                    format!("{} is not an empty LitePulse root", self.root.display()).into(),
                );
            }
        }
        Ok(())
    }

    fn state(&self) -> ServiceResult<State> {
        let Some(text) = read_text(&self.root.join(STATE), self.uid)? else {
            if self.root.join(CURRENT).symlink_metadata().is_ok() {
                return Err(
                    "LitePulse state.json is missing; restore it or use uninstall --purge".into(),
                );
            }
            return Ok(State::default());
        };
        let state: State = serde_json::from_str(&text).map_err(|error| {
            format!(
                "Invalid LitePulse state.json: {error}; use uninstall --purge to remove this root"
            )
        })?;
        if state
            .verified
            .as_deref()
            .is_some_and(|name| !valid_generation(name))
            || state.pending.as_ref().is_some_and(|pending| {
                !valid_generation(&pending.generation)
                    || Some(&pending.generation) == state.verified.as_ref()
                    || (state.verified.is_none() && pending.previous_job != PreviousJob::Absent)
            })
        {
            return Err("Invalid generation identity in LitePulse state.json".into());
        }
        Ok(state)
    }

    fn save_state(&self, state: &State) -> ServiceResult<()> {
        write_atomic(&self.root.join(STATE), &serde_json::to_vec_pretty(state)?)?;
        Ok(())
    }

    fn current_link(&self, generation: Option<&str>) -> ServiceResult<()> {
        let current = self.root.join(CURRENT);
        let bin = self.root.join("bin");
        if let Some(name) = generation {
            let dir = self.generation(name)?;
            directory(&dir, self.uid)?.ok_or("The verified or pending generation is missing")?;
            let target = Path::new(GENERATIONS).join(name);
            if fs::read_link(&current).ok().as_deref() != Some(target.as_path()) {
                platform::replace_link(&current, &target)?;
            }
            if fs::read_link(&bin).ok().as_deref() != Some(Path::new("current/bin")) {
                platform::replace_link(&bin, Path::new("current/bin"))?;
            }
        } else {
            remove_file(&current)?;
            remove_file(&bin)?;
        }
        Ok(())
    }

    fn restore(&self, state: &State, previous_job: PreviousJob) -> ServiceResult<()> {
        let stop = control_deadline();
        if previous_job == PreviousJob::Absent {
            self.withdraw(&[LABEL])?;
        }
        if self.domain(stop)? {
            self.unload(LABEL, stop)?;
        }
        let lease = self.lease(stop)?;
        self.current_link(state.verified.as_deref())?;
        self.save_state(state)?;
        if previous_job != PreviousJob::Absent {
            self.publish_plist()?;
        }
        drop(lease);
        let start = Instant::now() + STARTUP_WAIT;
        if previous_job == PreviousJob::Loaded && self.domain(start)? {
            self.start(start, true)?;
        }
        Ok(())
    }

    fn lease(&self, deadline: Instant) -> ServiceResult<File> {
        let file = regular(&self.root.join(RUN_LEASE), self.uid, OFlags::RDWR)?
            .ok_or("LitePulse supervisor lease is missing; use uninstall --purge")?;
        lock_until(&file, deadline)?;
        Ok(file)
    }

    fn prune(&self, state: &State) -> ServiceResult<()> {
        if state.pending.is_some() {
            return Err("Cannot prune during pending activation".into());
        }
        let Some(_) = directory(&self.generations(), self.uid)? else {
            return Ok(());
        };
        platform::open_dir(&self.root)?.sync_all()?;
        for entry in fs::read_dir(self.generations())? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or("Unexpected generation name")?;
            if state.verified.as_deref() == Some(name) {
                continue;
            }
            if !valid_generation(name.strip_suffix(".partial").unwrap_or(name)) {
                return Err(format!("Unexpected entry in generations: {name}").into());
            }
            let path = entry.path();
            if let Some(dir) = directory(&path, self.uid)? {
                platform::remove_tree(&path, &dir)?;
            }
        }
        Ok(())
    }

    fn generation_record(&self, name: &str) -> ServiceResult<SavedRecord> {
        SavedRecord::read(&self.generation(name)?.join(RECORD), self.uid)?
            .ok_or(INVALID_RECORD.into())
    }

    fn installed(&self, state: &State) -> ServiceResult<SavedRecord> {
        let name = state.verified.as_deref().ok_or(NOT_INSTALLED)?;
        if !self.owned_plist(LABEL)? {
            return Err(NOT_INSTALLED.into());
        }
        self.generation_record(name)
    }

    fn plan(&self, args: &[String], state: &State) -> ServiceResult<(Plan, SavedRecord)> {
        let (args, options) = take_options(args)?;
        let (layout, previous) = match state.verified.as_deref() {
            Some(name) => (
                self.layout(&self.generation(name)?),
                Some(self.generation_record(name)?),
            ),
            None => (
                self.layout(&self.generations().join("preview")),
                SavedRecord::read(&self.retained_record(), self.uid)?,
            ),
        };
        let relay = previous
            .as_ref()
            .is_some_and(|saved| saved.transaction_relay);
        let budget = previous
            .as_ref()
            .map_or(DEFAULT_BEACON_BUDGET_MIB, |saved| saved.beacon_budget_mib);
        let wait = previous
            .as_ref()
            .map_or(STARTUP_WAIT, |saved| saved.startup_wait);
        let plan = plan_with_record(
            &layout,
            &args,
            previous.map(|saved| saved.record),
            Some(relay),
        )?;
        // Validate the balance wait before a root is claimed or any job changes.
        wait_deadline(plan.wait)?;
        let saved = SavedRecord {
            record: plan.record.clone(),
            transaction_relay: plan.transaction_relay.unwrap_or(false),
            beacon_budget_mib: options.beacon_budget_mib.unwrap_or(budget),
            startup_wait: options.startup_wait.unwrap_or(wait),
        };
        Ok((plan, saved))
    }

    fn preview(&self, saved: &SavedRecord) -> ServiceResult<i32> {
        println!("# {}\n{}", self.plist_path(LABEL).display(), self.plist()?);
        println!("# Generation settings\n{:#}", saved.json());
        let layout = self.layout(&self.generations().join("preview"));
        let rpc = supervisor::rpc_command(&layout, saved);
        let arguments = std::iter::once(rpc.get_program())
            .chain(rpc.get_args())
            .map(|arg| arg.to_str().ok_or("Invalid RPC argument"))
            .collect::<Result<Vec<_>, _>>()?;
        println!("# RPC arguments\n{}", serde_json::to_string(&arguments)?);
        Ok(0)
    }

    fn install_state(&self, root: Option<&File>) -> ServiceResult<State> {
        match self.root_kind()? {
            RootKind::Current
                if self
                    .root
                    .join(platform::PURGE_DIR)
                    .symlink_metadata()
                    .is_ok() =>
            {
                Err("A purge was interrupted; finish it with service uninstall --purge".into())
            }
            RootKind::Current => self.state(),
            RootKind::Legacy => Err(LEGACY.into()),
            RootKind::Empty => {
                if root.is_some() {
                    self.check_unclaimed_root()?;
                }
                Ok(State::default())
            }
        }
    }

    fn install_command(&self, args: &[String]) -> ServiceResult<i32> {
        let deadline = control_deadline();
        let root = self.lock(false, deadline)?;
        let mut state = self.install_state(root.as_ref())?;
        let (mut plan, mut saved) = self.plan(args, &state)?;
        if plan.dry_run {
            return self.preview(&saved);
        }
        let root = if let Some(root) = root {
            root
        } else {
            let root = self.lock(true, deadline)?.ok_or(NOT_INSTALLED)?;
            state = self.install_state(Some(&root))?;
            (plan, saved) = self.plan(args, &state)?;
            root
        };
        if self.root_kind()? == RootKind::Empty {
            self.claim_root(&root)?;
        }
        if let Some(pending) = state.pending.take() {
            self.restore(&state, pending.previous_job)?;
        }
        self.install(&plan, &saved, &state)?;
        let until = wait_deadline(plan.wait)?;
        drop(root);
        if plan.wait.is_some() {
            self.status(&saved.record, plan.wait, until)
        } else {
            Ok(0)
        }
    }

    fn install(&self, plan: &Plan, saved: &SavedRecord, state: &State) -> ServiceResult<()> {
        let wait = saved.startup_wait;
        let prepare = Instant::now()
            .checked_add(wait)
            .ok_or("Startup wait exceeds the system clock")?;
        self.check_domain(prepare)?;
        ensure_directory(&self.units, self.uid)?;
        if self.owned_plist(LEGACY_RPC)?
            || self.owned_plist(LEGACY_BEACON)?
            || self.job(LEGACY_RPC, prepare)?.is_some()
            || self.job(LEGACY_BEACON, prepare)?.is_some()
        {
            return Err(LEGACY.into());
        }
        let has_plist = self.owned_plist(LABEL)?;
        let job = self.job(LABEL, prepare)?;
        if state.verified.is_none() && (has_plist || job.is_some()) {
            return Err(
                "A non-verified installation still has a job; run uninstall --purge".into(),
            );
        }
        let previous_job = if job.as_ref().is_some_and(|job| !job.stopping) {
            PreviousJob::Loaded
        } else if has_plist {
            PreviousJob::Published
        } else {
            PreviousJob::Absent
        };
        if job.is_none() {
            check_ports(&saved.record)?;
        }
        let executable = env::current_exe()?;
        let lighthouse = std::path::absolute(&plan.lighthouse)?;
        validate_arm64(&executable)?;
        validate_arm64(&lighthouse)?;
        run_until(
            Command::new("/usr/bin/perl").args(["-MIO::Socket::INET", "-e", "1"]),
            prepare,
        )?;
        if state.verified.is_some() {
            self.current_link(state.verified.as_deref())?;
        }
        self.prune(state)?;
        self.prepare_root()?;
        let name = new_generation();
        let generation = self.generation(&name)?;
        self.stage(&generation, &executable, &lighthouse, saved, prepare)?;
        let gate = directory(&generation, self.uid)?.ok_or("The staged generation disappeared")?;
        lock_until(&gate, prepare)?;
        remaining(prepare)?;
        let pending = State {
            verified: state.verified.clone(),
            pending: Some(Pending {
                generation: name.clone(),
                previous_job,
            }),
        };
        let committed = State {
            verified: Some(name.clone()),
            pending: None,
        };
        let result = (|| {
            let stop = control_deadline();
            // Keep the login entry point published. Publish pending only once
            // the old supervisor can no longer start store maintenance.
            self.unload(LABEL, stop)?;
            let lease = self.lease(stop)?;
            check_ports(&saved.record)?;
            self.save_state(&pending)?;
            self.current_link(Some(&name))?;
            self.publish_plist()?;
            drop(lease);
            let deadline = Instant::now()
                .checked_add(wait)
                .ok_or("Startup wait exceeds the system clock")?;
            self.start(deadline, true)?;
            // Flush the replacement before the live-pair sample. Promotion
            // then needs only the rename and its directory sync.
            let commit = platform::prepare_atomic(
                &self.root.join(STATE),
                &serde_json::to_vec_pretty(&committed)?,
            )?;
            self.verify_started(&saved.record, &generation, deadline)?;
            remaining(deadline)?;
            Ok::<_, Box<dyn Error>>(commit)
        })();
        let commit = match result {
            Ok(commit) => commit,
            Err(error) => {
                drop(gate);
                self.restore(state, previous_job)
                    .map_err(|restore| format!("{error}; rollback remains pending: {restore}"))?;
                return Err(error);
            }
        };
        // Recovery follows the durable record. Keep both programs through this
        // decision, including a crash between observation and publication. The
        // next install prunes from a stable record after restoring its link.
        commit.publish()?;
        drop(gate);
        remove_file(&self.retained_record())?;
        println!("Loaded the LitePulse LaunchAgent. It starts at desktop login.");
        println!(
            "RPC endpoint: http://{}\nTransaction relay: {}\nCheck: {} service status",
            saved.record.listen,
            relay_status(saved.transaction_relay),
            shell_quote(&checked_path(&self.root.join("bin/litepulse"))?),
        );
        Ok(())
    }

    fn prepare_root(&self) -> ServiceResult<()> {
        platform::store_directory(&self.root, &self.store(), self.uid)?;
        for dir in [
            self.data(),
            self.log_directory(),
            self.generations(),
            self.data().join("litepulse"),
            self.store(),
        ] {
            ensure_directory(&dir, self.uid)?;
        }
        for path in self
            .log_paths()
            .into_iter()
            .chain([self.root.join(RUN_LEASE)])
        {
            if regular(&path, self.uid, OFlags::RDONLY)?.is_none() {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?
                    .sync_all()?;
            }
        }
        if let Some(secret) = regular(&self.secret(), self.uid, OFlags::RDONLY)? {
            if secret.metadata()?.mode() & 0o777 != 0o600 {
                return Err("The Engine JWT file must have mode 0600".into());
            }
            JwtSecret::read(self.secret()).map_err(|error| format!("Engine JWT: {error}"))?;
        } else {
            let staged = temporary(&self.secret())?;
            remove_file(&staged)?;
            JwtSecret::create(&staged)?;
            sync_file(&File::open(&staged)?)?;
            platform::publish(&staged, &self.secret())?;
        }
        let path = self.root.join(LAUNCH_SCRIPT);
        if read_text(&path, self.uid)?.as_deref() != Some(LAUNCHER_SCRIPT) {
            write_atomic(&path, LAUNCHER_SCRIPT.as_bytes())?;
        }
        Ok(())
    }

    fn stage(
        &self,
        generation: &Path,
        executable: &Path,
        lighthouse: &Path,
        saved: &SavedRecord,
        deadline: Instant,
    ) -> ServiceResult<()> {
        let partial = generation.with_extension("partial");
        for dir in [&partial, &partial.join("bin"), &partial.join("lib")] {
            DirBuilder::new().mode(0o700).create(dir)?;
        }
        let layout = self.layout(&partial);
        for (source, dest) in [
            (executable, layout.executable.clone()),
            (lighthouse, layout.lighthouse()),
        ] {
            place(source, &dest)?;
            sync_file(&File::open(&dest)?)?;
            validate_arm64(&dest)?;
            platform::open_dir(dest.parent().unwrap())?.sync_all()?;
        }
        check_lighthouse(&layout.lighthouse(), deadline)?;
        write_atomic(
            &layout.launcher(),
            supervisor::beacon_launcher()?.as_bytes(),
        )?;
        write_atomic(
            &partial.join(RECORD),
            format!("{:#}\n", saved.json()).as_bytes(),
        )?;
        let lint = partial.join("lint.plist");
        write_atomic(&lint, self.plist()?.as_bytes())?;
        run_until(
            Command::new("/usr/bin/plutil")
                .args(["-lint", "--"])
                .arg(&lint),
            deadline,
        )?;
        remove_file(&lint)?;
        fs::rename(&partial, generation)?;
        platform::open_dir(&self.generations())?.sync_all()?;
        Ok(())
    }

    fn owns_arguments(&self, label: &str, arguments: &[String]) -> ServiceResult<bool> {
        let current = self.root.join(CURRENT);
        Ok(match label {
            LABEL => arguments == self.script_arguments()?,
            LEGACY_RPC => {
                arguments == ["/bin/sh".into(), checked_path(&current.join("rpc.sh"))?]
                    || arguments.first().is_some_and(|program| {
                        Path::new(program) == self.root.join("bin/litepulse")
                    })
            }
            LEGACY_BEACON => {
                arguments == ["/bin/sh".into(), checked_path(&current.join("beacon.sh"))?]
                    || arguments
                        == [
                            "/bin/sh".into(),
                            checked_path(&self.root.join("lib/lighthouse-run.sh"))?,
                        ]
            }
            _ => false,
        })
    }

    fn owned_plist(&self, label: &str) -> ServiceResult<bool> {
        if directory(&self.units, self.uid)?.is_none() {
            return Ok(false);
        }
        let path = self.plist_path(label);
        let Some(text) = read_text(&path, self.uid)? else {
            return Ok(false);
        };
        let label_element = format!("<key>Label</key><string>{label}</string>");
        let marker = if label == LABEL {
            MARKER
        } else {
            LEGACY_MARKER
        };
        if text.lines().any(|line| line == marker)
            && text.lines().any(|line| line.trim() == label_element)
            && let Some(arguments) = plist_arguments(&text)
            && self.owns_arguments(label, &arguments)?
        {
            return Ok(true);
        }
        Err(format!(
            "{} is not this installation's LaunchAgent plist",
            path.display()
        )
        .into())
    }

    fn publish_plist(&self) -> ServiceResult<()> {
        if !self.owned_plist(LABEL)? {
            let staged = self.root.join("agent.plist.new");
            write_atomic(&staged, self.plist()?.as_bytes())?;
            platform::publish(&staged, &self.plist_path(LABEL))?;
        }
        Ok(())
    }

    fn withdraw(&self, labels: &[&str]) -> ServiceResult<()> {
        let owned = labels
            .iter()
            .map(|label| self.owned_plist(label))
            .collect::<ServiceResult<Vec<_>>>()?;
        for (label, owned) in labels.iter().zip(owned) {
            if owned {
                remove_file(&self.plist_path(label))?;
            }
        }
        Ok(())
    }

    fn domain(&self, deadline: Instant) -> ServiceResult<bool> {
        let output = platform::capture(
            Command::new(LAUNCHCTL).args(["print", &self.domain]),
            deadline,
            platform::INSPECTION_BYTES,
            false,
        )?;
        if output.status.success() {
            Ok(true)
        } else if launchctl_message(&output, "Could not find domain") {
            Ok(false)
        } else {
            Err(format!(
                "LaunchAgent domain {} unavailable: {}",
                self.domain,
                String::from_utf8_lossy(&output.stderr).trim()
            )
            .into())
        }
    }

    fn check_domain(&self, deadline: Instant) -> ServiceResult<()> {
        if !self.domain(deadline)? {
            return Err(format!(
                "LaunchAgent domain {} is absent; run from the logged-in desktop account",
                self.domain
            )
            .into());
        }
        Ok(())
    }

    fn job(&self, label: &str, deadline: Instant) -> ServiceResult<Option<Job>> {
        let target = format!("{}/{label}", self.domain);
        let output = output_until(Command::new(LAUNCHCTL).args(["print", &target]), deadline)?;
        if !output.status.success() {
            if output.status.code() == Some(113)
                || launchctl_message(&output, "Could not find service")
                || launchctl_message(&output, "Could not find domain")
            {
                return Ok(None);
            }
            return Err(format!(
                "launchctl print {target}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )
            .into());
        }
        let job = Job::parse(
            &String::from_utf8_lossy(&output.stdout),
            &self.plist_path(label),
        )
        .ok_or_else(|| format!("Loaded {target} has a different plist path"))?;
        if !self.owns_arguments(label, &job.arguments)?
            || job
                .program
                .as_ref()
                .is_some_and(|program| job.arguments.first() != Some(program))
        {
            return Err(format!("Loaded {target} does not run this installation's program").into());
        }
        Ok(Some(job))
    }

    fn start(&self, deadline: Instant, explicit: bool) -> ServiceResult<()> {
        if !self.owned_plist(LABEL)? {
            return Err(NOT_INSTALLED.into());
        }
        if let Some(job) = self.job(LABEL, deadline)? {
            if job.stopping {
                self.wait_for_removal(LABEL, deadline)?;
            } else {
                if explicit && job.pid.is_none() {
                    run_until(
                        Command::new(LAUNCHCTL)
                            .args(["kickstart", &format!("{}/{LABEL}", self.domain)]),
                        deadline,
                    )?;
                }
                return Ok(());
            }
        }
        let bootstrap = run_until(
            Command::new(LAUNCHCTL)
                .args(["bootstrap", &self.domain])
                .arg(self.plist_path(LABEL)),
            deadline,
        );
        if let Err(error) = bootstrap {
            // Login may have registered exactly this job before bootstrap.
            if !self.job(LABEL, deadline)?.is_some_and(|job| !job.stopping) {
                return Err(error.into());
            }
        }
        remaining(deadline)?;
        Ok(())
    }

    fn unload(&self, label: &str, deadline: Instant) -> ServiceResult<()> {
        let Some(job) = self.job(label, deadline)? else {
            return Ok(());
        };
        if !job.stopping {
            let target = format!("{}/{label}", self.domain);
            let result = run_until(Command::new(LAUNCHCTL).args(["bootout", &target]), deadline);
            if let Err(error) = result {
                match self.job(label, deadline)? {
                    None => return Ok(()),
                    Some(job) if job.stopping => (),
                    Some(_) => return Err(error.into()),
                }
            }
        }
        self.wait_for_removal(label, deadline)
    }

    fn wait_for_removal(&self, label: &str, deadline: Instant) -> ServiceResult<()> {
        while let Some(job) = self.job(label, deadline)? {
            thread::sleep(UNLOAD_POLL.min(remaining(deadline).map_err(|_| {
                format!(
                    "launchd still lists {label}: {}. Retry to continue waiting.",
                    job.description
                )
            })?));
        }
        remaining(deadline)?;
        Ok(())
    }

    fn verify_started(
        &self,
        record: &Record,
        generation: &Path,
        deadline: Instant,
    ) -> ServiceResult<()> {
        let layout = self.layout(generation);
        let acknowledged = generation.join(SERVING);
        loop {
            remaining(deadline)?;
            let job = self
                .job(LABEL, deadline)?
                .ok_or("launchd unloaded the candidate during startup")?;
            if job.running
                && let Some(text) = read_text(&acknowledged, self.uid)?
                && let Ok(pair) = serde_json::from_str::<ServingPair>(&text)
                && job.pid == Some(pair.supervisor)
                && executable_is(pair.supervisor, &layout.executable, deadline)?
                && parent_pid(pair.launcher, deadline)? == Some(pair.supervisor)
                && ServingPair::observe(record, &layout, pair.supervisor, pair.launcher, deadline)?
                    == Some(pair)
                && self
                    .job(LABEL, deadline)?
                    .is_some_and(|job| job.running && job.pid == Some(pair.supervisor))
            {
                remaining(deadline)?;
                return Ok(());
            }
            let delay = remaining(deadline).map_err(|_| format!(
                "Candidate did not prove serving within --startup-wait ({}). See litepulse service logs.",
                job.description
            ))?;
            thread::sleep(STATUS_POLL_INTERVAL.min(delay));
        }
    }

    fn status(
        &self,
        record: &Record,
        wait: Option<WaitLimit>,
        deadline: Option<Instant>,
    ) -> ServiceResult<i32> {
        let query_deadline = || {
            deadline.map_or_else(
                || Instant::now() + BEACON_DEADLINE,
                |until| until.min(Instant::now() + BEACON_DEADLINE),
            )
        };
        self.check_domain(query_deadline())?;
        poll_status_with(record, wait, true, deadline, || {
            let job = self.job(LABEL, query_deadline())?;
            let recheckpoint = self.data().join(BEACON_RECHECKPOINT);
            let parked = job
                .as_ref()
                .is_some_and(|job| job.pid.is_none() && job.last_exit == Some(0))
                && regular(&recheckpoint, self.uid, OFlags::RDONLY)?.is_some();
            if parked {
                println!(
                    "Beacon re-checkpoint could not bring the data under budget. Check litepulse service logs."
                );
            }
            Ok(vec![ServiceState {
                name: LABEL.into(),
                running: job.as_ref().is_some_and(|job| job.running),
                failed: job.is_none() || parked,
                description: job.map_or_else(|| "unloaded".into(), |job| job.description),
            }])
        })
    }

    fn logs(&self, args: &[String]) -> ServiceResult<Command> {
        let (follow, lines) = logs_options(args)?;
        let mut tail = Command::new("/usr/bin/tail");
        if let Some(lines) = lines {
            tail.args(["-n", &lines.to_string()]);
        }
        if follow {
            tail.arg("-F");
        }
        for log in self.log_paths() {
            if regular(&log, self.uid, OFlags::RDONLY)?.is_none() {
                return Err(format!("Log is missing: {}", log.display()).into());
            }
            tail.arg(log);
        }
        Ok(tail)
    }

    fn uninstall(&self, state: &State) -> ServiceResult<i32> {
        let settings = state
            .verified
            .as_deref()
            .map(|name| self.generation_record(name))
            .transpose()?;
        self.withdraw(&[LABEL])?;
        let deadline = control_deadline();
        if self.domain(deadline)? {
            self.unload(LABEL, deadline)?;
        }
        // A fresh install interrupted before staging may not have made a lease.
        let _lease = self.cleanup_lease(deadline)?;
        if let Some(saved) = settings {
            ensure_directory(&self.data(), self.uid)?;
            write_atomic(
                &self.retained_record(),
                format!("{:#}\n", saved.json()).as_bytes(),
            )?;
        }
        let cleared = State::default();
        self.save_state(&cleared)?;
        self.current_link(None)?;
        self.prune(&cleared)?;
        remove_file(&self.root.join(LAUNCH_SCRIPT))?;
        println!(
            "Removed the LaunchAgent and programs. Kept data, settings and logs in {}.",
            self.root.display()
        );
        Ok(0)
    }

    fn cleanup_lease(&self, deadline: Instant) -> ServiceResult<Option<File>> {
        let lease = match regular(&self.root.join(RUN_LEASE), self.uid, OFlags::RDWR) {
            Ok(lease) => lease,
            // A damaged lease cannot be used to start the supervisor.
            Err(_) => return Ok(None),
        };
        if let Some(lease) = &lease {
            lock_until(lease, deadline)?;
        }
        Ok(lease)
    }

    fn purge(&self) -> ServiceResult<i32> {
        let deadline = control_deadline();
        let labels = [LABEL, LEGACY_RPC, LEGACY_BEACON];
        let lock = self.lock(false, deadline)?;
        let kind = self.root_kind()?;
        if kind == RootKind::Empty {
            let empty = lock
                .as_ref()
                .map(platform::empty)
                .transpose()?
                .unwrap_or(true);
            for label in labels {
                if self.owned_plist(label)? || self.job(label, deadline)?.is_some() {
                    return Err(
                        "LitePulse root identity is missing; refusing to withdraw the job".into(),
                    );
                }
            }
            if !empty {
                return Err("LitePulse root identity is missing".into());
            }
            // The last purge step can be interrupted after unlinking its marker.
            // In the absence of a job, the kernel removes only the empty directory.
            if let Some(dir) = &lock {
                platform::remove_empty_dir(&self.root, dir)?;
            }
            return Ok(0);
        }
        let root = lock.ok_or(NOT_INSTALLED)?;
        // Preserve the refusal of a redirected generations directory before withdrawal.
        directory(&self.generations(), self.uid)?;
        platform::store_directory(&self.root, &self.store(), self.uid)?;
        platform::store_directory(
            &self.root,
            &self.root.join(platform::PURGE_DIR).join("data/lighthouse"),
            self.uid,
        )?;
        // This is also recovery of an interrupted install or purge. No service
        // record, generation link, JWT or data file is needed to identify jobs.
        self.withdraw(&labels)?;
        if self.domain(deadline)? {
            for label in labels {
                self.unload(label, deadline)?;
            }
        }
        let _lease = self.cleanup_lease(deadline)?;
        platform::purge_tree(&self.root, &root, self.uid)?;
        println!(
            "Removed LitePulse LaunchAgents and {}.",
            self.root.display()
        );
        Ok(0)
    }

    fn plist(&self) -> ServiceResult<String> {
        let args: String = self
            .script_arguments()?
            .iter()
            .map(|value| format!("    <string>{}</string>\n", xml(value)))
            .collect();
        Ok(format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
{MARKER}
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProgramArguments</key>
  <array>
{args}  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>{SYSTEM_PATH}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>{THROTTLE_SECONDS}</integer>
  <key>ExitTimeOut</key><integer>{EXIT_SECONDS}</integer>
  <key>Umask</key><integer>63</integer>
</dict>
</plist>"#
        ))
    }
}

fn checked_path(path: &Path) -> ServiceResult<String> {
    path.to_str()
        .filter(|text| !text.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or_else(|| format!("Unsupported path: {}", path.display()).into())
}

fn parse_home(text: &str) -> Option<PathBuf> {
    let value = text.trim().strip_prefix("NFSHomeDirectory:")?.trim();
    (!value.contains('\n') && value.starts_with('/')).then(|| PathBuf::from(value))
}

fn same_inode(held: &File, named: &File) -> io::Result<()> {
    let (held, named) = (held.metadata()?, named.metadata()?);
    if (held.dev(), held.ino()) == (named.dev(), named.ino()) {
        Ok(())
    } else {
        Err(io::Error::other(
            "LitePulse installation changed; retry the command",
        ))
    }
}

fn lock_until(file: &File, deadline: Instant) -> io::Result<()> {
    loop {
        remaining(deadline)?;
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => thread::sleep(UNLOAD_POLL.min(remaining(deadline)?)),
            Err(TryLockError::Error(error)) => return Err(error),
        }
    }
}

fn logs_options(args: &[String]) -> ServiceResult<(bool, Option<u64>)> {
    let usage = "Use litepulse service logs with optional -f and -n LINES";
    let mut follow = false;
    let mut lines = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-f" if !follow => follow = true,
            "-n" if lines.is_none() => {
                lines = Some(
                    args.next()
                        .and_then(|value| value.parse().ok())
                        .ok_or(usage)?,
                );
            }
            _ => return Err(usage.into()),
        }
    }
    Ok((follow, lines))
}

fn validate_arm64(path: &Path) -> ServiceResult<()> {
    let mut header = [0; 16];
    File::open(path)
        .and_then(|mut executable| executable.read_exact(&mut header))
        .map_err(|error| format!("Cannot read native executable {}: {error}", path.display()))?;
    // Little-endian 64-bit Mach-O, CPU_TYPE_ARM64, MH_EXECUTE.
    if header[0..4] != 0xfeed_facfu32.to_le_bytes()
        || header[4..8] != 0x0100_000cu32.to_le_bytes()
        || header[12..16] != 2u32.to_le_bytes()
    {
        return Err(format!("{} is not a native arm64 Mach-O executable", path.display()).into());
    }
    Ok(())
}

fn check_lighthouse(path: &Path, deadline: Instant) -> ServiceResult<()> {
    // The pinned version is a short line. Allow one service I/O buffer on each stream.
    let output = platform::capture(
        Command::new(path).arg("--version"),
        deadline,
        SERVICE_IO_BUFFER,
        true,
    )?;
    if !output.status.success()
        || !String::from_utf8_lossy(&output.stdout)
            .split_ascii_whitespace()
            .any(|word| word == LIGHTHOUSE_BUILD)
    {
        return Err(format!("Lighthouse-Pulse {LIGHTHOUSE_BUILD} is required").into());
    }
    Ok(())
}

fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The specific XML emitted by the current and unreleased installers.
fn plist_arguments(text: &str) -> Option<Vec<String>> {
    let (_, args) = text.split_once("<key>ProgramArguments</key>\n  <array>\n")?;
    let (args, _) = args.split_once("  </array>")?;
    args.lines()
        .map(|line| {
            let value = line
                .trim()
                .strip_prefix("<string>")?
                .strip_suffix("</string>")?;
            Some(
                value
                    .replace("&gt;", ">")
                    .replace("&lt;", "<")
                    .replace("&amp;", "&"),
            )
        })
        .collect()
}

fn launchctl_message(output: &Output, message: &str) -> bool {
    [&output.stdout, &output.stderr]
        .iter()
        .any(|text| String::from_utf8_lossy(text).contains(message))
}

struct Job {
    running: bool,
    pid: Option<u32>,
    stopping: bool,
    last_exit: Option<i32>,
    program: Option<String>,
    arguments: Vec<String>,
    description: String,
}

impl Job {
    fn parse(text: &str, plist: &Path) -> Option<Self> {
        let get = |name| {
            text.lines()
                .filter_map(|line| line.strip_prefix('\t'))
                .filter_map(|line| line.split_once(" = "))
                .find_map(|(key, value)| (key == name).then_some(value))
        };
        if Path::new(get("path")?) != plist {
            return None;
        }
        let (_, args) = text.split_once("\n\targuments = {\n")?;
        let (args, _) = args.split_once("\n\t}")?;
        let arguments = args
            .lines()
            .map(|line| line.strip_prefix("\t\t").map(str::to_owned))
            .collect::<Option<Vec<_>>>()?;
        let state = get("state").unwrap_or("unknown");
        let raw_pid = get("pid").unwrap_or("-");
        let runs = get("runs").unwrap_or("-");
        let last = get("last exit code")
            .or_else(|| get("last terminating signal"))
            .unwrap_or("-");
        let pid = raw_pid.parse::<u32>().ok().filter(|&pid| pid > 0);
        Some(Self {
            running: state == "running" && pid.is_some(),
            pid,
            stopping: state == "SIGTERMed",
            last_exit: get("last exit code").and_then(|code| code.parse().ok()),
            program: get("program").map(str::to_owned),
            arguments,
            description: format!("{state}, pid {raw_pid}, runs {runs}, last exit {last}"),
        })
    }
}

fn lsof_address(address: SocketAddr) -> String {
    match address {
        SocketAddr::V4(address) => format!("TCP@{}:{}", address.ip(), address.port()),
        SocketAddr::V6(address) => format!("TCP@[{}]:{}", address.ip(), address.port()),
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ServingPair {
    supervisor: u32,
    launcher: u32,
    beacon: u32,
    rpc: u32,
}

impl ServingPair {
    fn observe(
        record: &Record,
        layout: &Layout,
        supervisor: u32,
        launcher: u32,
        deadline: Instant,
    ) -> ServiceResult<Option<Self>> {
        let engine = (Ipv4Addr::LOCALHOST, record.engine_port).into();
        let beacon = (Ipv4Addr::LOCALHOST, record.beacon_port).into();
        let Some(rpc) = listener(record.listen, supervisor, &layout.executable, deadline)? else {
            return Ok(None);
        };
        if listener(engine, supervisor, &layout.executable, deadline)? != Some(rpc) {
            return Ok(None);
        }
        Ok(
            listener(beacon, launcher, &layout.lighthouse(), deadline)?.map(|beacon| Self {
                supervisor,
                launcher,
                beacon,
                rpc,
            }),
        )
    }
}

fn listener(
    address: SocketAddr,
    parent: u32,
    executable: &Path,
    deadline: Instant,
) -> ServiceResult<Option<u32>> {
    let output = output_until(
        Command::new(LSOF).args([
            "-nP",
            "-a",
            "-i",
            &lsof_address(address),
            "-sTCP:LISTEN",
            "-Fp",
        ]),
        deadline,
    )?;
    if !output.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut pids = text
        .lines()
        .filter_map(|line| line.strip_prefix('p'))
        .map(str::parse::<u32>);
    let Some(Ok(pid)) = pids.next() else {
        return Ok(None);
    };
    if pid == 0
        || pids.any(|other| other.ok() != Some(pid))
        || !executable_is(pid, executable, deadline)?
    {
        return Ok(None);
    }
    Ok((parent_pid(pid, deadline)? == Some(parent)).then_some(pid))
}

fn parent_pid(pid: u32, deadline: Instant) -> ServiceResult<Option<u32>> {
    let output = output_until(
        Command::new("/bin/ps").args(["-o", "ppid=", "-p", &pid.to_string()]),
        deadline,
    )?;
    Ok(output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().parse().ok())
        .flatten())
}

#[cfg(target_os = "macos")]
fn executable_is(pid: u32, expected: &Path, deadline: Instant) -> ServiceResult<bool> {
    let pid = pid.to_string();
    // Intersect PID, text mappings and this exact staged file. Only the PID
    // field needs parsing, even when the account path contains spaces.
    let output = output_until(
        Command::new(LSOF)
            .args(["-a", "-p", &pid, "-d", "txt", "-Fp"])
            .arg(expected),
        deadline,
    )?;
    Ok(output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.strip_prefix('p') == Some(pid.as_str())))
}

#[cfg(not(target_os = "macos"))]
fn executable_is(pid: u32, expected: &Path, _deadline: Instant) -> ServiceResult<bool> {
    Ok(fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|path| path == expected))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    pub(super) struct Sandbox {
        pub(super) home: PathBuf,
        pub(super) service: Instance,
    }

    impl Sandbox {
        pub(super) fn new(test: &str) -> Self {
            let home = env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("litepulse & launchd-{test}-{}", std::process::id()));
            DirBuilder::new().mode(0o700).create(&home).unwrap();
            let service = Instance::at(&home, fs::metadata(&home).unwrap().uid());
            let root = service.lock(true, control_deadline()).unwrap().unwrap();
            service.claim_root(&root).unwrap();
            drop(root);
            Self { home, service }
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.home).unwrap();
        }
    }

    #[test]
    fn generation_pruning_waits_for_a_commit_and_keeps_the_verified_payload() {
        let test = Sandbox::new("prune");
        let service = &test.service;
        let old = "1-1";
        let next = "2-1";
        ensure_directory(&service.generations(), service.uid).unwrap();
        let prior = service.generation(old).unwrap();
        let candidate = service.generation(next).unwrap();
        for path in [&prior, &candidate] {
            ensure_directory(path, service.uid).unwrap();
        }
        let pending = State {
            verified: Some(old.into()),
            pending: Some(Pending {
                generation: next.into(),
                previous_job: PreviousJob::Loaded,
            }),
        };
        service.save_state(&pending).unwrap();
        service.current_link(Some(next)).unwrap();
        assert_eq!(service.state().unwrap(), pending);
        assert!(service.prune(&pending).is_err());
        assert!(prior.is_dir() && candidate.is_dir());

        let restored = State {
            verified: Some(old.into()),
            pending: None,
        };
        service.current_link(Some(old)).unwrap();
        service.save_state(&restored).unwrap();
        service.prune(&service.state().unwrap()).unwrap();
        assert!(prior.is_dir() && !candidate.exists());
        assert_eq!(
            fs::read_link(service.root.join(CURRENT)).unwrap(),
            Path::new(GENERATIONS).join(old)
        );
    }

    #[test]
    fn refuses_a_linked_root_and_keeps_the_controller_lock_independent_of_programs() {
        let test = Sandbox::new("root");
        let service = &test.service;
        symlink(&test.home, service.generations()).unwrap();
        assert!(service.lock(false, control_deadline()).unwrap().is_some());
        assert!(service.prune(&State::default()).is_err());
        fs::remove_file(service.generations()).unwrap();
        let saved = test.home.join("saved");
        fs::rename(&service.root, &saved).unwrap();
        symlink(&saved, &service.root).unwrap();
        assert!(service.lock(false, control_deadline()).is_err());
        fs::remove_file(&service.root).unwrap();
        let support = service.root.parent().unwrap();
        let support_real = test.home.join("support");
        fs::rename(support, &support_real).unwrap();
        fs::rename(saved, support_real.join("LitePulse")).unwrap();
        symlink(support_real, support).unwrap();
        assert!(service.lock(false, control_deadline()).is_err());
    }

    #[test]
    fn removal_uses_root_identity_even_with_damaged_state_and_skips_link_targets() {
        let test = Sandbox::new("purge");
        let service = &test.service;
        let sentinel = test.home.join("outside");
        fs::write(&sentinel, b"outside").unwrap();
        symlink(&sentinel, service.root.join("current")).unwrap();
        fs::write(service.root.join(STATE), b"malformed").unwrap();
        assert!(service.state().is_err());
        let nested = service.root.join("nested");
        fs::create_dir(&nested).unwrap();
        fs::write(nested.join(ROOT_MARKER), LABEL).unwrap();
        let dir = service.lock(false, control_deadline()).unwrap().unwrap();
        assert!(
            service
                .root_kind()
                .is_ok_and(|kind| kind == RootKind::Current)
        );
        assert!(platform::purge_tree(&service.root, &dir, service.uid).is_err());
        assert!(nested.join(ROOT_MARKER).exists());
        assert!(service.root.join(ROOT_MARKER).exists());
        fs::remove_dir_all(nested).unwrap();
        let beacon = service.root.join("beacon");
        fs::create_dir(&beacon).unwrap();
        symlink(&sentinel, beacon.join("restored-file")).unwrap();
        assert!(platform::check_recheckpoint(&service.root, &beacon, service.uid).is_err());
        let staged = service.root.join(platform::PURGE_DIR);
        ensure_directory(&staged, service.uid).unwrap();
        fs::rename(service.root.join(STATE), staged.join(STATE)).unwrap();
        platform::purge_tree(&service.root, &dir, service.uid).unwrap();
        assert_eq!(fs::read(sentinel).unwrap(), b"outside");
        assert!(service.lock(false, control_deadline()).unwrap().is_none());
    }

    #[test]
    fn store_walk_rejects_links_to_its_components() {
        let test = Sandbox::new("store");
        let service = &test.service;
        let outside = test.home.join("outside");
        fs::create_dir(&outside).unwrap();
        symlink(&outside, service.data()).unwrap();
        assert!(platform::store_directory(&service.root, &service.store(), service.uid).is_err());
        fs::remove_file(service.data()).unwrap();
        ensure_directory(&service.data(), service.uid).unwrap();
        symlink(&outside, service.store()).unwrap();
        assert!(
            platform::check_recheckpoint(&service.root, &service.store(), service.uid).is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn store_walk_rejects_a_mount_at_any_component() {
        for path in ["/proc", "/proc/sys"] {
            assert!(platform::store_directory(Path::new("/"), Path::new(path), 0).is_err());
        }
    }

    #[test]
    fn preview_preserves_a_pending_trial_and_rejects_a_zero_wait() {
        let test = Sandbox::new("preview");
        let service = &test.service;
        ensure_directory(&service.units, service.uid).unwrap();
        ensure_directory(&service.generations(), service.uid).unwrap();
        let pending = "1-2";
        ensure_directory(&service.generation(pending).unwrap(), service.uid).unwrap();
        service
            .save_state(&State {
                verified: None,
                pending: Some(Pending {
                    generation: pending.into(),
                    previous_job: PreviousJob::Absent,
                }),
            })
            .unwrap();
        service.current_link(Some(pending)).unwrap();
        service.publish_plist().unwrap();
        let original = fs::read(service.root.join(STATE)).unwrap();
        let mut args = ["--lighthouse", "/missing", "--dry-run"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(service.install_command(&args).unwrap(), 0);
        args.extend(["--wait".into(), "0".into()]);
        assert!(
            service
                .install_command(&args)
                .unwrap_err()
                .to_string()
                .contains("positive")
        );
        assert_eq!(fs::read(service.root.join(STATE)).unwrap(), original);
        assert_eq!(
            fs::read_link(service.root.join(CURRENT)).unwrap(),
            Path::new(GENERATIONS).join(pending)
        );
        assert!(service.owned_plist(LABEL).unwrap());
    }

    #[test]
    fn subprocess_capture_refuses_flooding_either_pipe() {
        for line in ["printf 12345", "printf 12345 >&2"] {
            let result = platform::capture(
                Command::new("/bin/sh").args(["-c", line]),
                control_deadline(),
                // The fixture emits one byte more than its declared cap.
                4,
                true,
            );
            assert!(result.unwrap_err().to_string().contains("output exceeded"));
        }
    }

    #[test]
    fn launcher_resolves_the_generation_once_and_preserves_space_in_paths() {
        let test = Sandbox::new("shell");
        let service = &test.service;
        ensure_directory(&service.generations(), service.uid).unwrap();
        let generation = service.generation("3-1").unwrap();
        fs::create_dir_all(generation.join("bin")).unwrap();
        let program = generation.join("bin/litepulse");
        fs::write(&program, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n").unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        write_atomic(
            &service.root.join(LAUNCH_SCRIPT),
            LAUNCHER_SCRIPT.as_bytes(),
        )
        .unwrap();
        service.current_link(Some("3-1")).unwrap();
        let text = service.plist().unwrap();
        let args = plist_arguments(&text).unwrap();
        assert_eq!(args, service.script_arguments().unwrap());
        assert!(text.contains("&amp;"));
        let output = Command::new(&args[0]).args(&args[1..]).output().unwrap();
        assert!(output.status.success(), "{:?}", output);
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("service\n--supervise\n{}\n3-1\n", service.root.display())
        );

        fs::remove_file(service.root.join(CURRENT)).unwrap();
        symlink(&generation, service.root.join(CURRENT)).unwrap();
        assert!(
            !Command::new(&args[0])
                .args(&args[1..])
                .output()
                .unwrap()
                .status
                .success()
        );
    }

    #[test]
    fn plist_ownership_rechecks_arguments_without_using_the_generation_record() {
        let test = Sandbox::new("plist");
        let service = &test.service;
        ensure_directory(&service.units, service.uid).unwrap();
        service.publish_plist().unwrap();
        assert!(service.owned_plist(LABEL).unwrap());
        assert!(
            service
                .owns_arguments(
                    LEGACY_RPC,
                    &[
                        "/bin/sh".into(),
                        checked_path(&service.root.join("current/rpc.sh")).unwrap(),
                    ]
                )
                .unwrap()
        );
        assert!(
            service
                .owns_arguments(
                    LEGACY_BEACON,
                    &[
                        "/bin/sh".into(),
                        checked_path(&service.root.join("lib/lighthouse-run.sh")).unwrap(),
                    ]
                )
                .unwrap()
        );
        let foreign = service
            .plist()
            .unwrap()
            .replace("launch-agent.sh", "other.sh");
        write_atomic(&service.plist_path(LABEL), foreign.as_bytes()).unwrap();
        assert!(service.withdraw(&[LABEL]).is_err());
        assert!(service.plist_path(LABEL).is_file());
    }
}
