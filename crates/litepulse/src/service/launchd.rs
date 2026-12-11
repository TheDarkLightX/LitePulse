//! Per-user macOS LaunchAgents for the loopback LitePulse stack.
//!
//! An installation lives in one root directory:
//!
//! ```text
//! ROOT/.litepulse-launchd   marker: the installation's launchd label
//! ROOT/generations/G/       one complete install: programs, launcher,
//!                           service.json and the two launch scripts
//! ROOT/current -> generations/G
//! ROOT/bin -> current/bin   the stable program path
//! ROOT/data, ROOT/logs      kept across generations
//! ```
//!
//! The two plists never name a generation: they run `/bin/sh
//! ROOT/current/rpc.sh` and `/bin/sh ROOT/current/beacon.sh`, and each script
//! names only its own generation's files. A generation is written completely
//! before one atomic rename of `current` publishes it, so launchd, at login or
//! any other time, starts either the previous generation or the new one,
//! never a mixture of their settings.

use std::{
    fs::{DirBuilder, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, symlink},
    path::Component,
    process::{Output, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use litepulse::disk::{DEFAULT_EXECUTION_LIMIT, DEFAULT_TOTAL_LIMIT};

use super::*;

const LABEL: &str = "io.github.thedarklightx.litepulse";
const MARKER: &str = "<!-- Written by LitePulse's launchd installer. -->";
const ROOT_MARKER: &str = ".litepulse-launchd";
const LITEPULSE: &str = "LitePulse";
const GENERATIONS: &str = "generations";
const CURRENT: &str = "current";
const PREVIEW: &str = "preview";
const RECORD: &str = "service.json";
const RPC_SCRIPT: &str = "rpc.sh";
const BEACON_SCRIPT: &str = "beacon.sh";
const LIGHTHOUSE_BUILD: &str = "Lighthouse-Pulse/v2.5.1-e671e9d";
const NOT_INSTALLED: &str = "LitePulse has no LaunchAgent installation here";
const LEGACY: &str = "This installation uses the earlier layout (programs in ROOT/bin and \
     ROOT/lib). Run `service uninstall` with the program that installed it, which keeps the \
     data and settings, then install again.";
const LAUNCHCTL: &str = "/bin/launchctl";
const LSOF: &str = "/usr/sbin/lsof";

/// The longest file name macOS accepts, in bytes (`NAME_MAX` in
/// <sys/syslimits.h>).
const NAME_MAX: usize = 255;
/// The instance name is longest in the Beacon plist's temporary name while it
/// is written, `.LABEL-NAME.beacon.plist.new`, so this keeps every managed
/// name within NAME_MAX.
const INSTANCE_MAX: usize =
    NAME_MAX - ".".len() - LABEL.len() - "-".len() - ".beacon.plist".len() - ".new".len();

/// The RPC agent's restart and stop windows, as deploy/litepulse.service and
/// the systemd unit set them: RestartSec=35s matches the incumbent's dial
/// history window between process starts, and TimeoutStopSec=20s is two
/// application shutdown windows (runtime::SHUTDOWN_GRACE), one to drain and
/// one to reap.
const RPC_THROTTLE_SECONDS: u64 = 35;
const RPC_EXIT_TIMEOUT_SECONDS: u64 = 2 * litepulse::runtime::SHUTDOWN_GRACE.as_secs();
/// launchd's documented default throttle (launchd.plist(5), ThrottleInterval:
/// "jobs will not be spawned more than once every 10 seconds"). The launcher
/// restarts lighthouse itself, so launchd only restarts the launcher shell.
const BEACON_THROTTLE_SECONDS: u64 = 10;
/// The Compose stack's stop_grace_period for lighthouse (LIGHTHOUSE_STOP, 3min).
const BEACON_EXIT_TIMEOUT_SECONDS: u64 = 180;

/// launchd sends SIGKILL once a job outlives its ExitTimeOut. A killed process
/// runs no handlers, so its teardown is part of what an orderly exit inside
/// ExitTimeOut already does; the controller allows the same window again for
/// it to be reaped. Expiry only reports the job still listed: a retry keeps
/// waiting for the same bootout instead of sending another.
const UNLOAD_WINDOWS: u32 = 2;
/// ExitTimeOut is a whole number of seconds (launchd.plist(5)), so one poll a
/// second resolves the unload wait to the unit its deadline is written in.
const UNLOAD_POLL: Duration = Duration::from_secs(1);
/// A bounded subprocess is polled at 1 ms, then at twice the previous
/// interval, so a finished command is noticed within max(1 ms, its own run
/// time) and a long one costs a logarithmic number of polls. 1 ms is the unit
/// of the millisecond timers the polls replace.
const FIRST_POLL: Duration = Duration::from_millis(1);

/// No startup time has been measured on a Mac. Until one is, an upgrade allows
/// the new agents the time the Beacon agent is allowed for an orderly stop:
/// reopening the same warm database is no more work than closing it. Callers
/// set `--startup-wait SECONDS`; expiry restores the previous generation.
const DEFAULT_STARTUP_WAIT_SECONDS: u64 = BEACON_EXIT_TIMEOUT_SECONDS;
const STARTUP_WAIT_FLAG: &str = "--startup-wait";

/// The re-checkpoint threshold of the Compose stack (COMPOSE_LIGHTHOUSE's
/// LH_DB_BUDGET_MB), as MiB of the Lighthouse data directory.
const DEFAULT_BEACON_BUDGET_MIB: u64 = 2000;
const MIB: u64 = 1 << 20;
/// LitePulse stops when execution plus Lighthouse data exceed its total disk
/// limit (disk::DEFAULT_TOTAL_LIMIT, 8 GB), and the execution store alone may
/// reach disk::DEFAULT_EXECUTION_LIMIT (3 GiB). The launcher measures the
/// Lighthouse directory as the guard does (logical bytes of regular files), so
/// a budget at most this large re-checkpoints before the total guard trips.
const BEACON_BUDGET_MAX_MIB: u64 = (DEFAULT_TOTAL_LIMIT - DEFAULT_EXECUTION_LIMIT - 1) / MIB;
const _: () = assert!(
    BEACON_BUDGET_MAX_MIB * MIB + DEFAULT_EXECUTION_LIMIT < DEFAULT_TOTAL_LIMIT
        && (BEACON_BUDGET_MAX_MIB + 1) * MIB + DEFAULT_EXECUTION_LIMIT >= DEFAULT_TOTAL_LIMIT
        && DEFAULT_BEACON_BUDGET_MIB <= BEACON_BUDGET_MAX_MIB
);
const BEACON_BUDGET_FLAG: &str = "--beacon-db-budget-mib";
/// The agents' logs are outside the RPC's watched directories, so the launcher
/// copies a log aside and truncates it once it passes this size: Lighthouse's
/// own per-file rotation size (`lighthouse bn --help`, --logfile-max-size,
/// default 200 MB), read as MiB. One rotated copy is kept per log.
const LOG_LIMIT_MIB: u64 = 200;
const LOG_NAMES: [&str; 2] = ["litepulse.log", "lighthouse.log"];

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

Install a pair of user LaunchAgents on Apple Silicon. They start at login
and restart while loaded. Stop unloads them for this login session.
A fresh install needs the pinned native lighthouse-pulse binary. The RPC
services bind only to loopback. Transaction relay defaults to disabled.
Use --enable-transaction-relay to permit wallet sends or --no-transaction-relay
to turn relay off. The choice is saved across restarts and upgrades.
Lighthouse keeps its database across restarts and re-checkpoints when its
data directory passes --beacon-db-budget-mib (default 2000, at most 4557, so
that LitePulse's 8 GB total disk limit is not reached first). The choice is
saved. Each install is a complete generation that replaces the previous one
at once. An upgrade keeps the previous generation until both new agents
listen on their ports, for at most --startup-wait seconds (default 180),
and restores it otherwise. --wait then waits for a verified balance.
Status reports readiness, the Beacon node and a verified balance. Uninstall
keeps data unless --purge is supplied. Logs shows tail's default line count
unless -n is given. An installed program manages only its own installation.
LITEPULSE_MACOS_INSTANCE names an isolated install. Set LITEPULSE_MACOS_HOME
on a named instance to use a temporary home; its agents last for this login
session only.
";

pub(super) fn dispatch(command: Option<&str>, args: &[String]) -> Result<i32, Box<dyn Error>> {
    if matches!(command, Some("--help" | "-h")) {
        print!("{HELP}");
        return Ok(0);
    }
    let instance = Instance::current()?;
    match command {
        Some("install") => instance.install(args),
        Some("status") => {
            let wait = status_wait(args)?;
            let (_, saved) = instance.installed()?;
            println!(
                "Configured transaction relay: {}",
                relay_status(saved.transaction_relay)
            );
            instance.status(&saved.record, wait)
        }
        Some("start" | "stop" | "restart") if args.is_empty() => {
            let action = command.unwrap();
            let _lock = instance.lock(false)?;
            // Stop needs only the installation's identity: it unloads each
            // loaded job it can prove is this installation's. Starting needs
            // a complete installation.
            if !instance.owned_root()? {
                return Err(NOT_INSTALLED.into());
            }
            instance.refuse_legacy()?;
            if action != "stop" {
                instance.installed()?;
            }
            instance.check_domain()?;
            if action != "start" {
                instance.stop()?;
            }
            if action != "stop" {
                instance.start()?;
            }
            Ok(0)
        }
        Some("logs") => instance.logs(args),
        Some("uninstall") if args.is_empty() || args == ["--purge"] => {
            instance.uninstall(!args.is_empty())
        }
        _ => Err(HELP.into()),
    }
}

fn relay_status(enabled: bool) -> &'static str {
    if enabled { "enabled" } else { "disabled" }
}

fn check_budget(mib: u64) -> Result<u64, Box<dyn Error>> {
    if (1..=BEACON_BUDGET_MAX_MIB).contains(&mib) {
        Ok(mib)
    } else {
        Err(format!(
            "{BEACON_BUDGET_FLAG} needs 1 to {BEACON_BUDGET_MAX_MIB} MiB, below LitePulse's \
             total disk limit less its execution limit"
        )
        .into())
    }
}

/// The launchd-only install options, removed from the shared ones.
#[derive(Debug, Default, PartialEq)]
struct Options {
    beacon_budget_mib: Option<u64>,
    startup_wait: Option<Duration>,
}

fn take_options(args: &[String]) -> Result<(Vec<String>, Options), Box<dyn Error>> {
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
            let wait = Duration::from_secs(value);
            if value == 0 || Instant::now().checked_add(wait).is_none() {
                return Err(format!(
                    "{STARTUP_WAIT_FLAG} needs at least 1 second, and a time this clock can reach"
                )
                .into());
            }
            options.startup_wait = Some(wait);
        }
    }
    Ok((rest, options))
}

fn valid_generation(text: &str) -> bool {
    !text.is_empty()
        && !text.contains("--")
        && !text.starts_with('-')
        && !text.ends_with('-')
        && text.bytes().all(|c| c.is_ascii_digit() || c == b'-')
}

fn new_generation() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos());
    format!("{nanos}-{}", std::process::id())
}

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

struct SavedRecord {
    record: Record,
    transaction_relay: bool,
    beacon_budget_mib: u64,
}

impl SavedRecord {
    fn read(path: &Path) -> Result<Option<Self>, Box<dyn Error>> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let value: Value = serde_json::from_str(&text).map_err(|_| INVALID_RECORD)?;
        let record = Record::parse(&value).ok_or(INVALID_RECORD)?;
        let transaction_relay = match value.get("transactionRelay") {
            None => false,
            Some(value) => value.as_bool().ok_or(INVALID_RECORD)?,
        };
        // Records from before the budget was saved take the default.
        let beacon_budget_mib = match value.get("beaconDbBudgetMib") {
            None => DEFAULT_BEACON_BUDGET_MIB,
            Some(value) => value
                .as_u64()
                .filter(|mib| check_budget(*mib).is_ok())
                .ok_or(INVALID_RECORD)?,
        };
        Ok(Some(Self {
            record,
            transaction_relay,
            beacon_budget_mib,
        }))
    }

    fn json(&self) -> Value {
        let mut value = self.record.json();
        value["transactionRelay"] = json!(self.transaction_relay);
        value["beaconDbBudgetMib"] = json!(self.beacon_budget_mib);
        value
    }
}

/// The installation that environment variables select.
struct Request {
    suffix: String,
    home: Option<PathBuf>,
    explicit: bool,
}

impl Request {
    fn parse(
        instance: Result<String, env::VarError>,
        home: Option<OsString>,
    ) -> Result<Self, Box<dyn Error>> {
        let suffix = match instance.as_deref() {
            Err(env::VarError::NotPresent) => String::new(),
            Ok(name) if valid_instance(name) => format!("-{name}"),
            _ => {
                return Err(format!(
                    "LITEPULSE_MACOS_INSTANCE needs 1–{INSTANCE_MAX} lowercase letters, digits \
                     or hyphens, starting with a letter or digit"
                )
                .into());
            }
        };
        if home.is_some() && suffix.is_empty() {
            return Err("LITEPULSE_MACOS_HOME requires a named LITEPULSE_MACOS_INSTANCE".into());
        }
        let home = home
            .map(|home| absolute_directory(home.into()))
            .transpose()?;
        Ok(Self {
            explicit: !suffix.is_empty(),
            suffix,
            home,
        })
    }
}

fn absolute_directory(path: PathBuf) -> Result<PathBuf, Box<dyn Error>> {
    if !path.is_absolute() {
        return Err("The installation home must be an absolute directory".into());
    }
    Ok(path.canonicalize()?)
}

fn root_of(home: &Path, suffix: &str) -> PathBuf {
    home.join("Library")
        .join("Application Support")
        .join(format!("{LITEPULSE}{suffix}"))
}

/// The suffix a root directory name stands for, if it is a valid one.
fn root_suffix(name: &str) -> Option<String> {
    let rest = name.strip_prefix(LITEPULSE)?;
    (rest.is_empty() || rest.strip_prefix('-').is_some_and(valid_instance)).then(|| rest.to_owned())
}

/// The installation an installed program belongs to, as (home, suffix). Any
/// program inside a directory `HOME/Library/Application Support/LitePulse*`
/// is treated as installed there, and must prove it: the directory's name and
/// its marker must name the same installation. A program that cannot prove
/// its installation is refused, never sent to the one the environment or the
/// default would select. A program elsewhere, such as a build or the mounted
/// image, is unbound.
fn bound_root(executable: &Path, uid: u32) -> Result<Option<(PathBuf, String)>, Box<dyn Error>> {
    let executable = executable
        .canonicalize()
        .map_err(|error| format!("Cannot locate this program ({error})"))?;
    // APFS is usually case-insensitive, so any spelling of these names is
    // the managed directory.
    let named = |path: Option<&Path>, name: &str| {
        path.and_then(Path::file_name)
            .and_then(|found| found.to_str())
            .is_some_and(|found| found.eq_ignore_ascii_case(name))
    };
    let Some(root) = executable.ancestors().skip(1).find(|dir| {
        dir.file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.get(..LITEPULSE.len()))
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(LITEPULSE))
            && named(dir.parent(), "Application Support")
            && named(dir.parent().and_then(Path::parent), "Library")
    }) else {
        return Ok(None);
    };
    let unproven = |why: &str| {
        format!(
            "This program is inside {}, but {why}, so it cannot tell which installation it \
             belongs to. Nothing was changed. Use the program in the release image instead.",
            root.display()
        )
    };
    let suffix = root
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(root_suffix)
        .ok_or_else(|| unproven("the directory name is not an installation name"))?;
    let marker = root.join(ROOT_MARKER);
    let label = match regular_file(&marker, uid) {
        Ok(true) => fs::read_to_string(&marker)
            .map_err(|_| unproven("its installation marker cannot be read"))?,
        Ok(false) => return Err(unproven("its installation marker is missing").into()),
        Err(_) => return Err(unproven("its installation marker is unsafe").into()),
    };
    if label != format!("{LABEL}{suffix}") {
        return Err(unproven("its installation marker names another installation").into());
    }
    let home = root
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or_else(|| unproven("it has no home directory"))?;
    Ok(Some((home.to_owned(), suffix)))
}

/// Chooses the installation: an installed program manages its own, and an
/// explicit environment that names another one is refused before anything
/// changes. Otherwise the environment selects it.
fn resolve(
    request: Request,
    bound: Option<(PathBuf, String)>,
    login_home: Option<&Path>,
) -> Result<(PathBuf, String), Box<dyn Error>> {
    let requested_home = request.home.as_deref().or(login_home);
    if let Some((home, suffix)) = bound {
        let requested = requested_home.map(|home| root_of(home, &request.suffix));
        if request.explicit && requested.as_deref() != Some(root_of(&home, &suffix).as_path()) {
            return Err(format!(
                "This program belongs to the LitePulse installation at {}, but \
                 LITEPULSE_MACOS_INSTANCE and LITEPULSE_MACOS_HOME select another. Unset them, \
                 or run the other installation's own program.",
                root_of(&home, &suffix).display()
            )
            .into());
        }
        return Ok((home, suffix));
    }
    let home = requested_home.ok_or("The installation home must be an absolute directory")?;
    Ok((home.to_owned(), request.suffix))
}

/// The home directory of the user account, from Directory Services: launchd
/// scans that home's LaunchAgents at login, whatever HOME says.
fn account_home() -> Option<PathBuf> {
    let name = Command::new("/usr/bin/id").arg("-un").output().ok()?;
    let name = String::from_utf8(name.stdout).ok()?;
    let output = Command::new("/usr/bin/dscl")
        .args([
            ".",
            "-read",
            &format!("/Users/{}", name.trim()),
            "NFSHomeDirectory",
        ])
        .output()
        .ok()?;
    output.status.success().then_some(())?;
    parse_home(&String::from_utf8_lossy(&output.stdout)).and_then(|home| home.canonicalize().ok())
}

/// `dscl . -read /Users/NAME NFSHomeDirectory` prints the value after the key,
/// on the same line or, when long, on the next.
fn parse_home(text: &str) -> Option<PathBuf> {
    let value = text.trim().strip_prefix("NFSHomeDirectory:")?.trim();
    (!value.contains('\n') && value.starts_with('/')).then(|| PathBuf::from(value))
}

/// Whether the GUI domain exists, from `launchctl print gui/UID`.
fn domain_state(success: bool, output: &str) -> Option<bool> {
    if success {
        Some(true)
    } else if output.contains("Could not find domain") {
        Some(false)
    } else {
        None
    }
}

/// Runs a command, killing it if it is still running at `deadline`.
fn output_until(
    command: &mut Command,
    deadline: Option<Instant>,
) -> Result<Output, Box<dyn Error>> {
    let Some(deadline) = deadline else {
        return Ok(command.stdin(Stdio::null()).output()?);
    };
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Read both pipes while waiting, so a full pipe cannot stall the child.
    let reader = |pipe: Option<Box<dyn Read + Send>>| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let stdout = reader(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let stderr = reader(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let mut pause = FIRST_POLL;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let now = Instant::now();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{command:?} did not finish in time").into());
        }
        thread::sleep(pause.min(deadline - now));
        pause = pause.saturating_mul(2);
    };
    Ok(Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

fn run_until(command: &mut Command, deadline: Option<Instant>) -> Result<(), Box<dyn Error>> {
    let output = output_until(command, deadline)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{command:?} failed: {} ({})",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into())
    }
}

/// The process IDs in `lsof -F p` output.
fn lsof_pids(text: &str) -> Vec<u32> {
    text.lines()
        .filter_map(|line| line.strip_prefix('p')?.parse().ok())
        .collect()
}

/// The file names in `lsof -F n` output, here a process's `txt` entries: its
/// executable and the libraries it maps, in an order lsof does not promise.
fn lsof_names(text: &str) -> Vec<PathBuf> {
    text.lines()
        .filter_map(|line| line.strip_prefix('n'))
        .map(PathBuf::from)
        .collect()
}

/// How `lsof -i` names a TCP socket address.
fn lsof_address(address: SocketAddr) -> String {
    match address {
        SocketAddr::V4(address) => format!("TCP@{}:{}", address.ip(), address.port()),
        SocketAddr::V6(address) => format!("TCP@[{}]:{}", address.ip(), address.port()),
    }
}

/// Whether exactly the expected process listens: a socket that another
/// process holds, alone or beside the candidate, is not the candidate's.
fn only_listener(listeners: &[u32], expected: u32) -> bool {
    !listeners.is_empty() && listeners.iter().all(|&pid| pid == expected)
}

struct Instance {
    library: PathBuf,
    root: PathBuf,
    units: PathBuf,
    label: String,
    domain: String,
    uid: u32,
    /// Launchd scans only the login's own LaunchAgents folder at login.
    session_only: bool,
}

impl Instance {
    fn current() -> Result<Self, Box<dyn Error>> {
        if !cfg!(target_arch = "aarch64") {
            return Err("macOS service installation requires native Apple Silicon".into());
        }
        let id = Command::new("/usr/bin/id").arg("-u").output()?;
        let uid: u32 = std::str::from_utf8(&id.stdout)?.trim().parse()?;
        if !id.status.success() || uid == 0 {
            return Err("Run the macOS installer as the logged-in desktop user".into());
        }
        let request = Request::parse(
            env::var("LITEPULSE_MACOS_INSTANCE"),
            env::var_os("LITEPULSE_MACOS_HOME"),
        )?;
        // HOME only selects the default home; an unusable HOME is unset.
        let login_home = env::var_os("HOME").and_then(|home| absolute_directory(home.into()).ok());
        let bound = bound_root(&env::current_exe()?, uid)?;
        let (home, suffix) = resolve(request, bound, login_home.as_deref())?;
        if !directory(&home, uid)? {
            return Err("The installation home is missing".into());
        }
        let session_only = account_home().as_deref() != Some(home.as_path());
        Ok(Self::at(&home, &suffix, uid, session_only))
    }

    fn at(home: &Path, suffix: &str, uid: u32, session_only: bool) -> Self {
        let library = home.join("Library");
        Self {
            root: root_of(home, suffix),
            units: library.join("LaunchAgents"),
            library,
            label: format!("{LABEL}{suffix}"),
            domain: format!("gui/{uid}"),
            uid,
            session_only,
        }
    }

    fn labels(&self) -> [String; 2] {
        [
            format!("{}.rpc", self.label),
            format!("{}.beacon", self.label),
        ]
    }

    fn exit_timeout(&self, label: &str) -> u64 {
        if *label == self.labels()[0] {
            RPC_EXIT_TIMEOUT_SECONDS
        } else {
            BEACON_EXIT_TIMEOUT_SECONDS
        }
    }

    fn plist(&self, label: &str) -> PathBuf {
        self.units.join(format!("{label}.plist"))
    }

    fn data(&self) -> PathBuf {
        self.root.join("data")
    }

    fn secret(&self) -> PathBuf {
        self.data().join("jwt.hex")
    }

    /// Where uninstall keeps the settings for a later install, and where the
    /// earlier layout kept its record.
    fn retained_record(&self) -> PathBuf {
        self.data().join(RECORD)
    }

    fn log_directory(&self) -> PathBuf {
        self.root.join("logs")
    }

    fn log_paths(&self) -> [PathBuf; 2] {
        LOG_NAMES.map(|name| self.log_directory().join(name))
    }

    fn generations(&self) -> PathBuf {
        self.root.join(GENERATIONS)
    }

    /// The layout of one generation: its programs, with the shared data.
    fn layout(&self, generation: &Path) -> Layout {
        Layout {
            scope: Scope::User,
            executable: generation.join("bin/litepulse"),
            lib: generation.join("lib"),
            data: self.data(),
            units: self.units.clone(),
        }
    }

    /// The fixed arguments of each plist: the shell runs the current
    /// generation's script.
    fn script_arguments(&self) -> [[String; 2]; 2] {
        let current = self.root.join(CURRENT);
        [RPC_SCRIPT, BEACON_SCRIPT].map(|script| {
            [
                "/bin/sh".to_owned(),
                current.join(script).to_string_lossy().into_owned(),
            ]
        })
    }

    /// A per-installation lock on the root directory. A command that waited
    /// for it checks that the root it locked is still the installation's,
    /// since a purge may have removed it meanwhile.
    fn lock(&self, create: bool) -> Result<File, Box<dyn Error>> {
        if create {
            for dir in [
                &self.library,
                &self.library.join("Application Support"),
                &self.root,
            ] {
                ensure_directory(dir, self.uid)?;
            }
        } else if !directory(&self.library, self.uid)?
            || !directory(&self.library.join("Application Support"), self.uid)?
            || !directory(&self.root, self.uid)?
        {
            return Err(NOT_INSTALLED.into());
        }
        let file = File::open(&self.root)?;
        file.lock()?;
        let held = file.metadata()?;
        let named = fs::symlink_metadata(&self.root).ok();
        if named.is_none_or(|named| (named.dev(), named.ino()) != (held.dev(), held.ino())) {
            return Err("The installation changed while this command waited; run it again".into());
        }
        Ok(file)
    }

    fn owned_root(&self) -> Result<bool, Box<dyn Error>> {
        if !directory(&self.library, self.uid)?
            || !directory(&self.library.join("Application Support"), self.uid)?
            || !directory(&self.root, self.uid)?
        {
            return Ok(false);
        }
        let marker = self.root.join(ROOT_MARKER);
        if !regular_file(&marker, self.uid)? || fs::read_to_string(marker)? != self.label {
            return Err(format!(
                "{} is not a LitePulse-managed directory",
                self.root.display()
            )
            .into());
        }
        Ok(true)
    }

    /// Takes ownership of an empty root, which only an install interrupted
    /// before writing the marker leaves. Returns whether the root was managed.
    fn claim_root(&self) -> Result<bool, Box<dyn Error>> {
        if fs::read_dir(&self.root)?.next().is_some() {
            return self.owned_root();
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.root.join(ROOT_MARKER))?;
        file.write_all(self.label.as_bytes())?;
        file.sync_all()?;
        Ok(false)
    }

    fn refuse_legacy(&self) -> Result<(), Box<dyn Error>> {
        let bin = fs::symlink_metadata(self.root.join("bin"));
        if bin.is_ok_and(|bin| bin.is_dir()) || self.root.join("lib").exists() {
            return Err(LEGACY.into());
        }
        Ok(())
    }

    /// The managed plist's text, or None when it is absent.
    fn owned_plist_text(&self, label: &str) -> Result<Option<String>, Box<dyn Error>> {
        if !directory(&self.units, self.uid)? {
            return Ok(None);
        }
        let path = self.plist(label);
        if !regular_file(&path, self.uid)? {
            return Ok(None);
        }
        let text = fs::read_to_string(&path)?;
        if !text.lines().any(|line| line == MARKER) {
            return Err(
                format!("{} is not a LitePulse-managed LaunchAgent", path.display()).into(),
            );
        }
        Ok(Some(text))
    }

    fn owned_plist(&self, label: &str) -> Result<bool, Box<dyn Error>> {
        Ok(self.owned_plist_text(label)?.is_some())
    }

    /// The generation `current` names, which is complete by construction.
    fn current_generation(&self) -> Result<Option<PathBuf>, Box<dyn Error>> {
        let link = self.root.join(CURRENT);
        let info = match fs::symlink_metadata(&link) {
            Ok(info) => info,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let invalid = || format!("{} is not a managed generation link", link.display());
        if !info.file_type().is_symlink() || info.uid() != self.uid {
            return Err(invalid().into());
        }
        let target = fs::read_link(&link)?;
        let mut parts = target.components();
        let name = match (parts.next(), parts.next(), parts.next()) {
            (Some(Component::Normal(dir)), Some(Component::Normal(name)), None)
                if dir == GENERATIONS =>
            {
                name.to_str().filter(|name| valid_generation(name))
            }
            _ => None,
        }
        .ok_or_else(invalid)?;
        let generation = self.generations().join(name);
        if !directory(&generation, self.uid)? {
            return Err(format!("{} names a missing generation", link.display()).into());
        }
        Ok(Some(generation))
    }

    /// The current generation and its settings, of a complete installation.
    fn installed(&self) -> Result<(PathBuf, SavedRecord), Box<dyn Error>> {
        if !self.owned_root()? {
            return Err(NOT_INSTALLED.into());
        }
        self.refuse_legacy()?;
        for label in self.labels() {
            if !self.owned_plist(&label)? {
                return Err(NOT_INSTALLED.into());
            }
        }
        let generation = self.current_generation()?.ok_or(NOT_INSTALLED)?;
        let saved = self.generation_record(&generation)?;
        saved.record.validate(false)?;
        Ok((generation, saved))
    }

    /// A complete generation's settings.
    fn generation_record(&self, generation: &Path) -> Result<SavedRecord, Box<dyn Error>> {
        let record = generation.join(RECORD);
        if !regular_file(&record, self.uid)? {
            return Err(INVALID_RECORD.into());
        }
        Ok(SavedRecord::read(&record)?.ok_or(INVALID_RECORD)?)
    }

    /// Removes what an interrupted command left: every generation other than
    /// the current one, and a half-made link. Runs under the lock.
    fn recover(&self) -> Result<(), Box<dyn Error>> {
        let current = self.current_generation()?;
        for name in [".current.new", ".bin.new"] {
            match fs::remove_file(self.root.join(name)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
                _ => (),
            }
        }
        if !directory(&self.generations(), self.uid)? {
            return Ok(());
        }
        for entry in fs::read_dir(self.generations())? {
            let path = entry?.path();
            if Some(&path) == current.as_ref() {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            let generation = name.strip_suffix(".partial").unwrap_or(name);
            if !valid_generation(generation) || !directory(&path, self.uid)? {
                return Err(format!("{} is not a managed generation", path.display()).into());
            }
            fs::remove_dir_all(&path)?;
        }
        Ok(())
    }

    /// Publishes `generation` with one atomic rename of `current`, and makes
    /// sure `bin` points through it.
    fn switch(&self, generation: &Path) -> Result<(), Box<dyn Error>> {
        let name = generation.file_name().ok_or("generation without a name")?;
        let link = |target: &Path, temporary: &str, name: &str| -> io::Result<()> {
            let temporary = self.root.join(temporary);
            let _ = fs::remove_file(&temporary);
            symlink(target, &temporary)?;
            fs::rename(&temporary, self.root.join(name))
        };
        link(&Path::new(GENERATIONS).join(name), ".current.new", CURRENT)?;
        if fs::read_link(self.root.join("bin")).ok().as_deref() != Some(Path::new("current/bin")) {
            link(Path::new("current/bin"), ".bin.new", "bin")?;
        }
        File::open(&self.root)?.sync_all()?;
        Ok(())
    }

    /// Whether this user's GUI domain exists. An absent domain is reported
    /// only when launchctl says so; other failures are errors.
    fn domain(&self) -> Result<bool, Box<dyn Error>> {
        let output = Command::new(LAUNCHCTL)
            .args(["print", &self.domain])
            .output()?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        domain_state(output.status.success(), &text).ok_or_else(|| {
            format!(
                "LaunchAgent domain {} unavailable; run from the logged-in desktop account ({})",
                self.domain,
                String::from_utf8_lossy(&output.stderr).trim()
            )
            .into()
        })
    }

    fn check_domain(&self) -> Result<(), Box<dyn Error>> {
        if !self.domain()? {
            return Err(format!(
                "LaunchAgent domain {} is absent; run from the logged-in desktop account",
                self.domain
            )
            .into());
        }
        Ok(())
    }

    fn job(&self, label: &str, deadline: Option<Instant>) -> Result<Option<Job>, Box<dyn Error>> {
        let target = format!("{}/{label}", self.domain);
        let output = output_until(Command::new(LAUNCHCTL).args(["print", &target]), deadline)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if output.status.code() == Some(113) || stderr.contains("Could not find service") {
                return Ok(None);
            }
            return Err(format!("launchctl print {target}: {}", stderr.trim()).into());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let job = Job::parse(&text, &self.plist(label))
            .ok_or_else(|| format!("loaded {target} does not belong to this installation"))?;
        Ok(Some(job))
    }

    /// Whether a loaded job runs this installation's fixed arguments. With
    /// the plist path Job::parse matched, this identifies the job even after
    /// its plist was removed.
    fn runs_our_program(&self, label: &str, job: &Job) -> bool {
        let index = usize::from(*label != self.labels()[0]);
        let expected = &self.script_arguments()[index];
        job.arguments == expected[..]
            && job
                .program
                .as_ref()
                .is_none_or(|program| *program == expected[0])
    }

    fn load(&self, label: &str) -> Result<bool, Box<dyn Error>> {
        if !self.owned_plist(label)? {
            return Err(NOT_INSTALLED.into());
        }
        if let Some(job) = self.job(label, None)? {
            if !job.stopping {
                return Ok(false);
            }
            self.wait_for_removal(label, self.unload_deadline(label))?;
        }
        run(Command::new(LAUNCHCTL)
            .args(["bootstrap", &self.domain])
            .arg(self.plist(label)))?;
        Ok(true)
    }

    fn start(&self) -> Result<(), Box<dyn Error>> {
        let labels = self.labels();
        let rpc_started = self.load(&labels[0])?;
        if let Err(error) = self.load(&labels[1]) {
            if rpc_started {
                self.unload(&labels[0])?;
            }
            return Err(error);
        }
        Ok(())
    }

    fn unload_deadline(&self, label: &str) -> Instant {
        Instant::now() + Duration::from_secs(self.exit_timeout(label)) * UNLOAD_WINDOWS
    }

    /// Unloads a loaded job this installation can prove is its own: its
    /// recorded plist path is ours and either that plist is ours or the job
    /// runs our fixed arguments. Every step shares one deadline.
    fn unload(&self, label: &str) -> Result<(), Box<dyn Error>> {
        let deadline = self.unload_deadline(label);
        let Some(job) = self.job(label, Some(deadline))? else {
            return Ok(());
        };
        // A job launchd is already terminating needs no second bootout; a
        // retry after an expired wait resumes waiting for the first one.
        if !job.stopping {
            if !self.owned_plist(label)? && !self.runs_our_program(label, &job) {
                return Err(
                    format!("refusing to unload {label}: it is not this installation's").into(),
                );
            }
            run_until(
                Command::new(LAUNCHCTL).args(["bootout", &format!("{}/{label}", self.domain)]),
                Some(deadline),
            )?;
        }
        // bootout can return while launchd still lists a terminating job.
        // Wait for removal before a restart or install reuses the label.
        self.wait_for_removal(label, deadline)
    }

    fn wait_for_removal(&self, label: &str, deadline: Instant) -> Result<(), Box<dyn Error>> {
        wait_for_unload(
            label,
            || self.job(label, Some(deadline)),
            deadline,
            || thread::sleep(UNLOAD_POLL.min(deadline.saturating_duration_since(Instant::now()))),
        )
    }

    fn stop(&self) -> Result<(), Box<dyn Error>> {
        for label in self.labels().iter().rev() {
            self.unload(label)?;
        }
        Ok(())
    }

    /// The previous settings: the current generation's, or those uninstall
    /// kept. The second value is the generation an upgrade may reuse
    /// Lighthouse from.
    fn previous(&self) -> Result<(Option<SavedRecord>, Option<PathBuf>), Box<dyn Error>> {
        if let Some(generation) = self.current_generation()? {
            let saved = self.generation_record(&generation)?;
            return Ok((Some(saved), Some(generation)));
        }
        if directory(&self.data(), self.uid)? && regular_file(&self.retained_record(), self.uid)? {
            return Ok((SavedRecord::read(&self.retained_record())?, None));
        }
        Ok((None, None))
    }

    fn plan(&self, args: &[String]) -> Result<(Plan, Settings, Options), Box<dyn Error>> {
        let (args, options) = take_options(args)?;
        let (saved, generation) = self.previous()?;
        let layout = self.layout(&generation.unwrap_or_else(|| self.generations().join(PREVIEW)));
        let (record, transaction_relay, budget) = match saved {
            Some(saved) => (
                Some(saved.record),
                saved.transaction_relay,
                saved.beacon_budget_mib,
            ),
            None => (None, false, DEFAULT_BEACON_BUDGET_MIB),
        };
        let plan = plan_with_record(&layout, &args, record, Some(transaction_relay))?;
        let settings = Settings {
            transaction_relay: plan.transaction_relay.unwrap_or(false),
            beacon_budget_mib: options.beacon_budget_mib.unwrap_or(budget),
        };
        Ok((plan, settings, options))
    }

    fn install(&self, args: &[String]) -> Result<i32, Box<dyn Error>> {
        // Preview is read-only and works without a launchd GUI session.
        if args.iter().any(|arg| arg == "--dry-run") {
            if self.owned_root()? {
                self.refuse_legacy()?;
            }
            let (plan, settings, _) = self.plan(args)?;
            let generation = self.generations().join(PREVIEW);
            for (label, plist) in self.labels().iter().zip(self.plists()?) {
                println!("# {}\n{plist}", self.plist(label).display());
            }
            for (name, script) in [RPC_SCRIPT, BEACON_SCRIPT].into_iter().zip(self.scripts(
                &generation,
                &plan.record,
                &settings,
            )?) {
                println!("# {}\n{script}", generation.join(name).display());
            }
            return Ok(0);
        }
        let lock = self.lock(true)?;
        let existing = self.claim_root()?;
        self.refuse_legacy()?;
        self.recover()?;
        let (plan, settings, options) = self.plan(args)?;
        let previous = self.current_generation()?;
        let plists = self.plists()?;
        self.check_domain()?;
        run(Command::new("/usr/bin/perl").args(["-MIO::Socket::INET", "-MFile::Find", "-e", "1"]))?;
        let executable = env::current_exe()?;
        // Read both programs' headers here; run Lighthouse only as staged,
        // where a volume mounted without execute permission cannot matter.
        let lighthouse = std::path::absolute(&plan.lighthouse)?;
        validate_arm64(&executable)?;
        validate_arm64(&lighthouse)?;
        let labels = self.labels();
        let mut loaded = [false; 2];
        for (i, label) in labels.iter().enumerate() {
            let owned = self.owned_plist(label)?;
            let job = self.job(label, None)?;
            loaded[i] = job.is_some();
            if let Some(job) = job
                && !(existing && (owned || self.runs_our_program(label, &job)))
            {
                return Err(format!("the launchd label {label} is already in use").into());
            }
        }
        if !loaded.iter().any(|&active| active) {
            check_ports(&plan.record)?;
        }

        let secret = self.secret();
        let existing_secret = regular_file(&secret, self.uid)?;
        if existing_secret {
            if fs::metadata(&secret)?.mode() & 0o077 != 0 {
                return Err(
                    format!("Engine JWT file must be private: {}", secret.display()).into(),
                );
            }
            JwtSecret::read(&secret)
                .map_err(|error| format!("Engine JWT {}: {error}", secret.display()))?;
        }
        for dir in [
            self.data(),
            self.units.clone(),
            self.log_directory(),
            self.data().join("litepulse"),
            self.data().join("lighthouse"),
            self.generations(),
        ] {
            ensure_directory(&dir, self.uid)?;
        }
        for log in self.log_paths() {
            if !regular_file(&log, self.uid)? {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(log)?;
            }
        }
        if !existing_secret {
            JwtSecret::create(&secret)?;
        }

        let saved = SavedRecord {
            record: plan.record,
            transaction_relay: settings.transaction_relay,
            beacon_budget_mib: settings.beacon_budget_mib,
        };
        let generation = self.generations().join(new_generation());
        self.write_generation(
            &generation,
            &executable,
            &lighthouse,
            &saved,
            &settings,
            |partial| self.check_generation(partial, &plists),
        )?;
        let staged = self.layout(&generation);

        let started = Instant::now();
        let result = (|| {
            self.stop()?;
            check_ports(&saved.record)?;
            self.switch(&generation)?;
            // The plists never change between generations; a fresh install
            // publishes them last, so an interruption leaves nothing for
            // launchd to load at login.
            self.publish_plists(&plists)?;
            self.start()?;
            if previous.is_some() {
                let wait = options
                    .startup_wait
                    .unwrap_or(Duration::from_secs(DEFAULT_STARTUP_WAIT_SECONDS));
                let deadline = Instant::now()
                    .checked_add(wait)
                    .ok_or("startup wait too long")?;
                self.verify_started(&saved.record, &staged, deadline)?;
            }
            Ok::<_, Box<dyn Error>>(())
        })();
        if let Err(error) = result {
            self.stop().map_err(|stop| {
                format!("{error}; rollback could not unload the candidate: {stop}")
            })?;
            match &previous {
                Some(previous) => {
                    self.switch(previous).map_err(|restore| {
                        format!("{error}; could not restore the previous generation: {restore}")
                    })?;
                    for (label, was_loaded) in labels.iter().zip(loaded) {
                        if was_loaded {
                            self.load(label).map_err(|restore| {
                                format!("{error}; could not reload {label}: {restore}")
                            })?;
                        }
                    }
                }
                None => self.withdraw().map_err(|withdraw| {
                    format!("{error}; could not withdraw the LaunchAgents: {withdraw}")
                })?,
            }
            fs::remove_dir_all(&generation)?;
            return Err(error);
        }
        // The new generation runs: retire the previous one and any settings
        // an uninstall kept.
        self.recover()?;
        if regular_file(&self.retained_record(), self.uid)? {
            fs::remove_file(self.retained_record())?;
        }
        drop(lock);
        if self.session_only {
            println!(
                "Loaded both LitePulse LaunchAgents for this login session only. Their plists \
                 are outside this account's LaunchAgents folder, so they do not start at the \
                 next login."
            );
        } else {
            println!("Loaded both LitePulse LaunchAgents. They start at user login.");
        }
        println!(
            "RPC endpoint: http://{}\nTransaction relay: {}\nCheck: {} service status",
            saved.record.listen,
            relay_status(settings.transaction_relay),
            shell_quote(&self.root.join("bin/litepulse").to_string_lossy())
        );
        if let Some(WaitLimit(limit)) = plan.wait {
            let rest = limit.map(|limit| limit.saturating_sub(started.elapsed()));
            self.status(&saved.record, Some(WaitLimit(rest)))
        } else {
            Ok(0)
        }
    }

    /// Writes a complete generation under a temporary name, then renames it:
    /// a generation directory without `.partial` is always complete.
    fn write_generation(
        &self,
        generation: &Path,
        executable: &Path,
        lighthouse: &Path,
        saved: &SavedRecord,
        settings: &Settings,
        check: impl FnOnce(&Path) -> Result<(), Box<dyn Error>>,
    ) -> Result<(), Box<dyn Error>> {
        let mut partial = generation.as_os_str().to_owned();
        partial.push(".partial");
        let partial = PathBuf::from(partial);
        for dir in [&partial, &partial.join("bin"), &partial.join("lib")] {
            DirBuilder::new().mode(0o700).create(dir)?;
        }
        let staged = self.layout(&partial);
        place(executable, &staged.executable)?;
        place(lighthouse, &staged.lighthouse())?;
        write(&staged.launcher(), LAUNCHER.as_bytes(), 0o600)?;
        write(
            &partial.join(RECORD),
            format!("{:#}\n", saved.json()).as_bytes(),
            0o600,
        )?;
        // The scripts name the final generation path, which the rename makes
        // valid.
        let scripts = self.scripts(generation, &saved.record, settings)?;
        for (name, script) in [RPC_SCRIPT, BEACON_SCRIPT].into_iter().zip(scripts) {
            write(&partial.join(name), script.as_bytes(), 0o600)?;
        }
        for file in [
            staged.executable.clone(),
            staged.lighthouse(),
            staged.launcher(),
            partial.join(RECORD),
            partial.join(RPC_SCRIPT),
            partial.join(BEACON_SCRIPT),
        ] {
            File::open(file)?.sync_all()?;
        }
        check(&partial)?;
        fs::rename(&partial, generation)?;
        File::open(self.generations())?.sync_all()?;
        Ok(())
    }

    /// Checks the copies that will run: Lighthouse by running it, where a
    /// volume mounted without execute permission cannot matter, and the
    /// plists with plutil.
    fn check_generation(&self, partial: &Path, plists: &[String; 2]) -> Result<(), Box<dyn Error>> {
        let staged = self.layout(partial);
        validate_arm64(&staged.executable)?;
        check_lighthouse(&staged.lighthouse())?;
        for plist in plists {
            let path = partial.join("lint.plist");
            write(&path, plist.as_bytes(), 0o600)?;
            run(Command::new("/usr/bin/plutil")
                .args(["-lint", "--"])
                .arg(&path))?;
            fs::remove_file(path)?;
        }
        Ok(())
    }

    fn publish_plists(&self, plists: &[String; 2]) -> Result<(), Box<dyn Error>> {
        for (label, plist) in self.labels().iter().zip(plists) {
            if self.owned_plist_text(label)?.as_deref() != Some(plist.as_str()) {
                write(&self.plist(label), plist.as_bytes(), 0o600)?;
            }
        }
        Ok(())
    }

    /// Removes both plists, so that no later login can load them, and the
    /// generation link a failed fresh install left.
    fn withdraw(&self) -> Result<(), Box<dyn Error>> {
        for label in self.labels() {
            if self.owned_plist(&label)? {
                fs::remove_file(self.plist(&label))?;
            }
        }
        for name in [CURRENT, "bin"] {
            let path = self.root.join(name);
            if fs::symlink_metadata(&path).is_ok_and(|info| info.file_type().is_symlink()) {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    /// Waits until `deadline` for both new agents to be running this
    /// generation's programs and listening: the RPC job's own process on its
    /// RPC address, and a Lighthouse process of this generation, the child of
    /// the Beacon job's launcher, on the Beacon REST port. A port another
    /// process holds does not count. The RPC job exiting fails at once.
    fn verify_started(
        &self,
        record: &Record,
        generation: &Layout,
        deadline: Instant,
    ) -> Result<(), Box<dyn Error>> {
        let labels = self.labels();
        let beacon = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), record.beacon_port);
        // Whether the process maps `program` as text, which only a process
        // running it does.
        let runs = |pid: u32, program: &Path| -> Result<bool, Box<dyn Error>> {
            let output = output_until(
                Command::new(LSOF).args(["-nP", "-a", "-p", &pid.to_string(), "-d", "txt", "-Fn"]),
                Some(deadline),
            )?;
            Ok(lsof_names(&String::from_utf8_lossy(&output.stdout))
                .iter()
                .any(|path| path.canonicalize().is_ok_and(|path| path == program)))
        };
        let listeners = |address: SocketAddr| -> Result<Vec<u32>, Box<dyn Error>> {
            // lsof exits 1 when nothing matches.
            let output = output_until(
                Command::new(LSOF).args([
                    "-nP",
                    "-a",
                    "-i",
                    &lsof_address(address),
                    "-sTCP:LISTEN",
                    "-Fp",
                ]),
                Some(deadline),
            )?;
            Ok(lsof_pids(&String::from_utf8_lossy(&output.stdout)))
        };
        let parent = |pid: u32| -> Result<Option<u32>, Box<dyn Error>> {
            let output = output_until(
                Command::new("/bin/ps").args(["-o", "ppid=", "-p", &pid.to_string()]),
                Some(deadline),
            )?;
            Ok(String::from_utf8_lossy(&output.stdout).trim().parse().ok())
        };
        let rpc_program = generation.executable.canonicalize()?;
        let lighthouse_program = generation.lighthouse().canonicalize()?;
        let mut last = String::new();
        loop {
            let mut pids = [0; 2];
            for (i, label) in labels.iter().enumerate() {
                let job = self
                    .job(label, Some(deadline))?
                    .ok_or_else(|| format!("launchd unloaded {label} during startup"))?;
                if i == 0 && job.runs.is_some_and(|runs| runs > 1) {
                    return Err(
                        format!("{label} exited during startup ({})", job.description).into(),
                    );
                }
                pids[i] = job.pid.unwrap_or(0);
                last = job.description;
            }
            let rpc = pids[0] != 0
                && only_listener(&listeners(record.listen)?, pids[0])
                && runs(pids[0], &rpc_program)?;
            let lighthouse = match listeners(beacon)?.as_slice() {
                [pid] => {
                    pids[1] != 0
                        && parent(*pid)? == Some(pids[1])
                        && runs(*pid, &lighthouse_program)?
                }
                _ => false,
            };
            if rpc && lighthouse {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(format!(
                    "the new agents did not start within the startup wait (LitePulse {}, \
                     Lighthouse {}; {last}). Set --startup-wait to allow longer.",
                    if rpc { "listening" } else { "not listening" },
                    if lighthouse {
                        "listening"
                    } else {
                        "not listening"
                    },
                )
                .into());
            }
            thread::sleep(STATUS_POLL_INTERVAL.min(deadline - now));
        }
    }

    fn status(&self, record: &Record, wait: Option<WaitLimit>) -> Result<i32, Box<dyn Error>> {
        self.check_domain()?;
        poll_status_with(record, wait, true, true, || {
            let mut states = Vec::new();
            for label in self.labels() {
                let job = self.job(&label, None)?;
                states.push(ServiceState {
                    name: label,
                    running: job.as_ref().is_some_and(|j| j.running),
                    failed: job.is_none(),
                    description: job.map_or_else(|| "unloaded".to_owned(), |j| j.description),
                });
            }
            Ok(states)
        })
    }

    fn logs(&self, args: &[String]) -> Result<i32, Box<dyn Error>> {
        if !self.owned_root()? {
            return Err(NOT_INSTALLED.into());
        }
        let (follow, lines) = logs_options(args)?;
        let mut tail = Command::new("/usr/bin/tail");
        if let Some(lines) = lines {
            tail.args(["-n", &lines.to_string()]);
        }
        if follow {
            tail.arg("-F");
        }
        directory(&self.log_directory(), self.uid)?;
        let logs = self.log_paths();
        for log in &logs {
            if !regular_file(log, self.uid)? {
                return Err(format!("Log is missing: {}", log.display()).into());
            }
        }
        Ok(tail.args(logs).status()?.code().unwrap_or(1))
    }

    /// Withdraws both plists first, so a login during the removal cannot
    /// load them, then unloads every job this installation can prove is its
    /// own, and only then removes programs or data.
    fn uninstall(&self, purge: bool) -> Result<i32, Box<dyn Error>> {
        let lock = self.lock(false)?;
        if !self.owned_root()? {
            return Err(NOT_INSTALLED.into());
        }
        self.refuse_legacy()?;
        let generation = self.current_generation()?;
        if let Some(generation) = &generation {
            self.generation_record(generation)?;
        }
        for label in self.labels() {
            self.owned_plist(&label)?;
        }
        for label in self.labels() {
            if self.owned_plist(&label)? {
                fs::remove_file(self.plist(&label))?;
            }
        }
        // The domain is checked after the plists are gone: a login before
        // this check is seen here, and one after it finds nothing to load.
        if self.domain()? {
            self.stop()?;
        } else {
            println!("No GUI session for this user: neither LaunchAgent is loaded.");
        }
        if purge {
            fs::remove_dir_all(&self.root)?;
            drop(lock);
            println!(
                "Removed LitePulse LaunchAgents and {}.",
                self.root.display()
            );
            return Ok(0);
        }
        if let Some(generation) = generation {
            ensure_directory(&self.data(), self.uid)?;
            fs::copy(
                generation.join(RECORD),
                self.data().join(".service.json.new"),
            )?;
            fs::rename(
                self.data().join(".service.json.new"),
                self.retained_record(),
            )?;
        }
        self.withdraw()?;
        if directory(&self.generations(), self.uid)? {
            fs::remove_dir_all(self.generations())?;
        }
        println!(
            "Removed both LaunchAgents and programs. Kept data, settings and logs in {}.",
            self.root.display()
        );
        Ok(0)
    }

    /// The two plists. Their only arguments are the shell and the current
    /// generation's script, so they are the same for every generation.
    fn plists(&self) -> Result<[String; 2], Box<dyn Error>> {
        let [rpc, beacon] = self.labels();
        let [rpc_log, beacon_log] = self.log_paths();
        let [rpc_args, beacon_args] = self.script_arguments();
        Ok([
            plist(
                &rpc,
                &rpc_args,
                &checked_path(&rpc_log)?,
                RPC_THROTTLE_SECONDS,
                RPC_EXIT_TIMEOUT_SECONDS,
            ),
            plist(
                &beacon,
                &beacon_args,
                &checked_path(&beacon_log)?,
                BEACON_THROTTLE_SECONDS,
                BEACON_EXIT_TIMEOUT_SECONDS,
            ),
        ])
    }

    /// The generation's two launch scripts. Each names only this generation's
    /// files and execs, so launchd's PID is the program's own.
    fn scripts(
        &self,
        generation: &Path,
        record: &Record,
        settings: &Settings,
    ) -> Result<[String; 2], Box<dyn Error>> {
        let layout = self.layout(generation);
        let (network, checkpoint) = record.consensus();
        let mut rpc_args = vec![
            checked_path(&layout.executable)?,
            "--network".into(),
            record.network.params().name.into(),
            "--listen".into(),
            record.listen.to_string(),
            "--beacon".into(),
            record.beacon_url(),
            "--datadir".into(),
            checked_path(&self.data().join("litepulse"))?,
            "--disk.watch".into(),
            checked_path(&self.data().join("lighthouse"))?,
            "--authrpc.listen".into(),
            format!("127.0.0.1:{}", record.engine_port),
            "--authrpc.jwtsecret".into(),
            checked_path(&self.secret())?,
        ];
        if !settings.transaction_relay {
            rpc_args.push(DISABLE_TRANSACTION_RELAY.into());
        }
        let environment = [
            ("LH_BINARY", checked_path(&layout.lighthouse())?),
            ("LH_DATADIR", checked_path(&self.data().join("lighthouse"))?),
            ("LH_NETWORK", network.into()),
            ("LH_CHECKPOINT_URL", checkpoint.into()),
            (
                "LH_EXECUTION_ENDPOINT",
                format!("http://127.0.0.1:{}", record.engine_port),
            ),
            ("LH_JWT", checked_path(&self.secret())?),
            ("LH_HTTP_ADDRESS", "127.0.0.1".into()),
            ("LH_HTTP_PORT", record.beacon_port.to_string()),
            ("LH_P2P_PORT", record.p2p_port.to_string()),
            ("LH_DISCOVERY_ON_START", "true".into()),
            (
                "LH_DATADIR_BUDGET_BYTES",
                (settings.beacon_budget_mib * MIB).to_string(),
            ),
            ("LH_LOG_DIR", checked_path(&self.log_directory())?),
            ("LH_LOG_NAMES", LOG_NAMES.join(" ")),
            ("LH_LOG_LIMIT_MB", LOG_LIMIT_MIB.to_string()),
        ]
        .into_iter()
        .chain(COMPOSE_LIGHTHOUSE.map(|(key, value)| {
            let value = match key {
                // Warm restarts: keep the Beacon database across starts.
                "LH_FRESH_START" => "false".into(),
                // The byte budget above replaces the Compose stack's du check.
                "LH_DB_BUDGET_MB" => "0".into(),
                "LIGHTHOUSE_EXTRA_FLAGS" => {
                    format!("{value} --disable-upnp --disable-enr-auto-update")
                }
                _ => value.into(),
            };
            (key, value)
        }));
        let header = "#!/bin/sh\n";
        let rpc = format!(
            "{header}exec {}\n",
            rpc_args
                .iter()
                .map(|arg| shell_quote(arg))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let exports: String = environment
            .map(|(key, value)| format!("export {key}={}\n", shell_quote(&value)))
            .collect();
        let beacon = format!(
            "{header}{exports}exec /bin/sh {}\n",
            shell_quote(&checked_path(&layout.launcher())?)
        );
        Ok([rpc, beacon])
    }
}

/// A path as plist or script text: valid UTF-8 without control characters.
fn checked_path(path: &Path) -> Result<String, Box<dyn Error>> {
    path.to_str()
        .filter(|text| !text.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or_else(|| format!("Unsupported path: {}", path.display()).into())
}

/// The launchd-only settings an install saves beside the shared record.
struct Settings {
    transaction_relay: bool,
    beacon_budget_mib: u64,
}

/// `-n 0` follows new output only, as tail does.
fn logs_options(args: &[String]) -> Result<(bool, Option<u64>), Box<dyn Error>> {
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
                        .and_then(|value| value.parse::<u64>().ok())
                        .ok_or(usage)?,
                );
            }
            _ => return Err(usage.into()),
        }
    }
    Ok((follow, lines))
}

/// Runs `FILE --version` by absolute path and requires the pinned build.
fn check_lighthouse(path: &Path) -> Result<(), Box<dyn Error>> {
    if !path.is_absolute() {
        return Err(format!(
            "Lighthouse-Pulse needs an absolute path: {}",
            path.display()
        )
        .into());
    }
    validate_arm64(path)?;
    let version = Command::new(path)
        .arg("--version")
        .output()
        .map_err(|error| format!("Cannot run Lighthouse-Pulse {}: {error}", path.display()))?;
    if !version.status.success()
        || !String::from_utf8_lossy(&version.stdout)
            .split_ascii_whitespace()
            .any(|word| word == LIGHTHOUSE_BUILD)
    {
        return Err(format!("Lighthouse-Pulse {LIGHTHOUSE_BUILD} is required").into());
    }
    Ok(())
}

fn valid_instance(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= INSTANCE_MAX
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn safe_path(path: &Path, uid: u32, is_dir: bool) -> Result<bool, Box<dyn Error>> {
    let info = match fs::symlink_metadata(path) {
        Ok(info) => info,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let kind_ok = if is_dir {
        info.is_dir()
    } else {
        info.is_file()
    };
    if info.uid() != uid || !kind_ok || info.mode() & 0o022 != 0 {
        return Err(format!(
            "Unsafe ownership, type or write permissions: {}",
            path.display()
        )
        .into());
    }
    Ok(true)
}

fn directory(path: &Path, uid: u32) -> Result<bool, Box<dyn Error>> {
    safe_path(path, uid, true)
}

fn regular_file(path: &Path, uid: u32) -> Result<bool, Box<dyn Error>> {
    safe_path(path, uid, false)
}

fn ensure_directory(path: &Path, uid: u32) -> Result<(), Box<dyn Error>> {
    if !directory(path, uid)? {
        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && directory(path, uid)? => {
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn validate_arm64(path: &Path) -> Result<(), Box<dyn Error>> {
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

fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn plist(label: &str, args: &[String], log: &str, throttle: u64, timeout: u64) -> String {
    let args: String = args
        .iter()
        .map(|value| format!("    <string>{}</string>\n", xml(value)))
        .collect();
    let (label, log) = (xml(label), xml(log));
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
{MARKER}
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProgramArguments</key>
  <array>
{args}  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>{throttle}</integer>
  <key>ExitTimeOut</key><integer>{timeout}</integer>
  <key>Umask</key><integer>63</integer>
  <key>StandardOutPath</key><string>{log}</string>
  <key>StandardErrorPath</key><string>{log}</string>
</dict>
</plist>"#
    )
}

struct Job {
    running: bool,
    pid: Option<u32>,
    stopping: bool,
    runs: Option<u32>,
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
        // `arguments = {` lists one argument per line, one tab deeper.
        let arguments = text
            .lines()
            .skip_while(|line| *line != "\targuments = {")
            .skip(1)
            .take_while(|line| *line != "\t}")
            .filter_map(|line| line.strip_prefix("\t\t"))
            .map(str::to_owned)
            .collect();
        let state = get("state").unwrap_or("unknown");
        let pid = get("pid").unwrap_or("-");
        let runs = get("runs").unwrap_or("-");
        let last = get("last exit code")
            .or_else(|| get("last terminating signal"))
            .unwrap_or("-");
        Some(Self {
            running: state == "running" && pid.parse::<u32>().is_ok_and(|pid| pid > 0),
            pid: pid.parse().ok().filter(|&pid| pid > 0),
            stopping: state == "SIGTERMed",
            runs: runs.parse().ok(),
            program: get("program").map(str::to_owned),
            arguments,
            description: format!("{state}, pid {pid}, runs {runs}, last exit {last}"),
        })
    }
}

fn wait_for_unload(
    label: &str,
    mut print_job: impl FnMut() -> Result<Option<Job>, Box<dyn Error>>,
    deadline: Instant,
    mut pause: impl FnMut(),
) -> Result<(), Box<dyn Error>> {
    while let Some(job) = print_job()? {
        if Instant::now() >= deadline {
            return Err(format!(
                "launchd did not unload {label}: {}. Run the command again to keep waiting.",
                job.description
            )
            .into());
        }
        pause();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::TryLockError;

    struct Sandbox {
        home: PathBuf,
        instance: Instance,
    }

    impl Sandbox {
        fn new(name: &str) -> Self {
            let home =
                env::temp_dir().join(format!("litepulse-launchd-{name}-{}", std::process::id()));
            DirBuilder::new().mode(0o700).create(&home).unwrap();
            let home = home.canonicalize().unwrap();
            let uid = fs::metadata(&home).unwrap().uid();
            // `&` checks the plist's XML escaping and the scripts' quoting.
            let instance = Instance::at(&home, "-macos-&-test", uid, false);
            Self { home, instance }
        }

        /// An installed generation with stand-in programs, made current.
        fn generation(&self, name: &str, relay: bool, engine_port: u16) -> PathBuf {
            let instance = &self.instance;
            drop(instance.lock(true).unwrap());
            if !instance.root.join(ROOT_MARKER).exists() {
                instance.claim_root().unwrap();
            }
            for dir in [
                instance.data(),
                instance.units.clone(),
                instance.generations(),
            ] {
                ensure_directory(&dir, instance.uid).unwrap();
            }
            let program = self.home.join("program");
            fs::write(&program, "stand-in").unwrap();
            let saved = SavedRecord {
                record: Record {
                    engine_port,
                    ..Record::default()
                },
                transaction_relay: relay,
                beacon_budget_mib: DEFAULT_BEACON_BUDGET_MIB,
            };
            let generation = instance.generations().join(name);
            instance
                .write_generation(
                    &generation,
                    &program,
                    &program,
                    &saved,
                    &settings(relay),
                    |_| Ok(()),
                )
                .unwrap();
            generation
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.home).unwrap();
        }
    }

    fn settings(transaction_relay: bool) -> Settings {
        Settings {
            transaction_relay,
            beacon_budget_mib: DEFAULT_BEACON_BUDGET_MIB,
        }
    }

    /// The arguments a script's last line passes, as the shell parses them.
    fn script_arguments(script: &str) -> Vec<String> {
        let printed = script.replace("\nexec ", "\nprintf '%s\\n' ");
        let output = Command::new("/bin/sh")
            .arg("-c")
            .arg(printed)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn plists_are_fixed_and_each_generation_names_its_own_settings() {
        let sandbox = Sandbox::new("plist");
        let instance = &sandbox.instance;
        let [rpc_plist, beacon_plist] = instance.plists().unwrap();
        let current = instance.root.join(CURRENT);
        for (text, script) in [(&rpc_plist, RPC_SCRIPT), (&beacon_plist, BEACON_SCRIPT)] {
            assert!(text.contains("<string>/bin/sh</string>"));
            let path = xml(&current.join(script).to_string_lossy());
            assert!(text.contains(&format!("<string>{path}</string>")), "{text}");
            assert!(text.contains("<key>KeepAlive</key><true/>"));
            assert!(text.contains("<key>Umask</key><integer>63</integer>"));
            assert!(!text.contains("8545") && !text.contains(GENERATIONS));
            if cfg!(target_os = "macos") {
                let path = sandbox.home.join("test.plist");
                fs::write(&path, text).unwrap();
                run(Command::new("/usr/bin/plutil")
                    .args(["-lint", "--"])
                    .arg(path))
                .unwrap();
            }
        }
        assert!(rpc_plist.contains("macos-&amp;-test.rpc"));

        let generation = instance.generations().join("7-7");
        let [rpc, beacon] = instance
            .scripts(&generation, &Record::default(), &settings(false))
            .unwrap();
        let args = script_arguments(&rpc);
        assert_eq!(args[0], generation.join("bin/litepulse").to_str().unwrap());
        for expected in [
            "127.0.0.1:8545",
            "127.0.0.1:8551",
            "http://127.0.0.1:5052",
            DISABLE_TRANSACTION_RELAY,
        ] {
            assert!(
                args.iter().any(|arg| arg == expected),
                "{expected}: {args:?}"
            );
        }
        assert!(
            args.iter()
                .any(|arg| arg.ends_with("LitePulse-macos-&-test/data/jwt.hex"))
        );
        for expected in [
            "export LH_HTTP_ADDRESS='127.0.0.1'",
            "export LH_CHECKPOINT_URL='https://checkpoint.pulsechain.com'",
            "export LH_FRESH_START='false'",
            "export LH_DB_BUDGET_MB='0'",
            "export LH_DATADIR_BUDGET_BYTES='2097152000'",
            "export LH_DISCOVERY_ON_START='true'",
            "export LH_LOG_NAMES='litepulse.log lighthouse.log'",
            "export LH_LOG_LIMIT_MB='200'",
        ] {
            assert!(beacon.lines().any(|line| line == expected), "{expected}");
        }
        assert!(beacon.contains("--disable-upnp --disable-enr-auto-update"));
        let launcher = script_arguments(&beacon);
        assert_eq!(
            launcher,
            [
                "/bin/sh",
                generation.join("lib/lighthouse-run.sh").to_str().unwrap()
            ]
        );
        let [relay, _] = instance
            .scripts(&generation, &Record::default(), &settings(true))
            .unwrap();
        assert!(
            !script_arguments(&relay)
                .iter()
                .any(|arg| arg == DISABLE_TRANSACTION_RELAY)
        );
    }

    #[test]
    fn every_interruption_leaves_launchd_one_complete_generation() {
        // A relay-disable upgrade that also moves the Engine port: the
        // reported mixed pair needs the RPC and Beacon scripts to disagree.
        for interrupted in 0..4 {
            let sandbox = Sandbox::new(&format!("switch-{interrupted}"));
            let instance = &sandbox.instance;
            let old = sandbox.generation("1-1", true, 8551);
            instance.switch(&old).unwrap();
            instance
                .publish_plists(&instance.plists().unwrap())
                .unwrap();
            // Steps of an install: write the generation, rename it complete,
            // switch `current`, publish the (unchanged) plists.
            if interrupted >= 1 {
                let new = sandbox.generation("2-2", false, 9551);
                if interrupted == 1 {
                    let mut partial = new.clone().into_os_string();
                    partial.push(".partial");
                    fs::rename(&new, partial).unwrap();
                }
                if interrupted >= 3 {
                    instance.switch(&new).unwrap();
                    instance
                        .publish_plists(&instance.plists().unwrap())
                        .unwrap();
                }
            }
            // What launchd starts at the next login: the scripts `current`
            // names, which must agree with each other and the record.
            let current = instance.root.join(CURRENT);
            let rpc = script_arguments(&fs::read_to_string(current.join(RPC_SCRIPT)).unwrap());
            let beacon = fs::read_to_string(current.join(BEACON_SCRIPT)).unwrap();
            let (generation, saved) = instance.installed().unwrap();
            let engine = format!("127.0.0.1:{}", saved.record.engine_port);
            assert!(rpc.contains(&engine), "{interrupted}: {rpc:?}");
            assert!(
                beacon.contains(&format!("'http://{engine}'")),
                "{interrupted}"
            );
            assert_eq!(
                rpc.iter().any(|arg| arg == DISABLE_TRANSACTION_RELAY),
                !saved.transaction_relay
            );
            assert_eq!(saved.transaction_relay, interrupted < 3, "{interrupted}");
            assert!(rpc[0].starts_with(generation.to_str().unwrap()));
            // The next command removes everything but the current generation.
            instance.recover().unwrap();
            let left: Vec<_> = fs::read_dir(instance.generations())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            assert_eq!(left, [generation]);
            assert!(fs::read_link(instance.root.join("bin")).unwrap() == Path::new("current/bin"));
            // A failed fresh install withdraws what login could load.
            instance.withdraw().unwrap();
            assert!(!instance.plist(&instance.labels()[0]).exists());
            assert!(instance.current_generation().unwrap().is_none());
        }
    }

    #[test]
    fn only_managed_generation_entries_are_recovered() {
        let sandbox = Sandbox::new("recover");
        let instance = &sandbox.instance;
        let generation = sandbox.generation("1-1", false, 8551);
        instance.switch(&generation).unwrap();
        fs::create_dir(instance.generations().join("notes")).unwrap();
        assert!(instance.recover().is_err());
        assert!(instance.generations().join("notes").exists());
        fs::remove_dir(instance.generations().join("notes")).unwrap();
        fs::remove_file(instance.root.join(CURRENT)).unwrap();
        symlink("../elsewhere", instance.root.join(CURRENT)).unwrap();
        assert!(instance.current_generation().is_err());
    }

    #[test]
    fn relay_defaults_off_and_survives_install_options_and_upgrades() {
        let sandbox = Sandbox::new("relay");
        let instance = &sandbox.instance;
        let args = |flag: Option<&str>| {
            ["--lighthouse", "/tmp/pinned-lighthouse", "--dry-run"]
                .into_iter()
                .chain(flag)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let relay = |flag| instance.plan(&args(flag)).unwrap().1.transaction_relay;
        assert!(!relay(None));
        drop(instance.lock(true).unwrap());
        instance.claim_root().unwrap();
        fs::create_dir_all(instance.data()).unwrap();
        let record = instance.retained_record();
        fs::write(&record, Record::default().json().to_string()).unwrap();
        assert!(!relay(None));
        assert!(relay(Some(ENABLE_TRANSACTION_RELAY)));
        let mut saved = SavedRecord {
            record: Record::default(),
            transaction_relay: true,
            beacon_budget_mib: DEFAULT_BEACON_BUDGET_MIB,
        };
        fs::write(&record, saved.json().to_string()).unwrap();
        assert!(relay(None));
        assert!(!relay(Some(DISABLE_TRANSACTION_RELAY)));
        saved.transaction_relay = false;
        fs::write(&record, saved.json().to_string()).unwrap();
        assert!(!relay(None));
        let mut invalid = saved.json();
        invalid["transactionRelay"] = json!("true");
        fs::write(&record, invalid.to_string()).unwrap();
        assert!(instance.plan(&args(None)).is_err());

        // A current generation's settings take precedence over kept ones.
        let generation = sandbox.generation("3-3", true, 8551);
        instance.switch(&generation).unwrap();
        assert!(relay(None));
    }

    #[test]
    fn relay_opt_in_rejects_conflicting_flags_and_external_listeners() {
        let sandbox = Sandbox::new("relay-guard");
        let instance = &sandbox.instance;
        let args = |extra: &[&str]| {
            [
                "--lighthouse",
                "/tmp/pinned-lighthouse",
                "--dry-run",
                ENABLE_TRANSACTION_RELAY,
            ]
            .into_iter()
            .chain(extra.iter().copied())
            .map(str::to_owned)
            .collect::<Vec<_>>()
        };
        assert!(instance.plan(&args(&[DISABLE_TRANSACTION_RELAY])).is_err());
        for address in ["0.0.0.0:8545", "192.0.2.10:8545", "[::]:8545"] {
            assert!(
                instance.plan(&args(&["--listen", address])).is_err(),
                "{address}"
            );
        }
        assert!(instance.plan(&args(&["--listen", "[::1]:8545"])).is_ok());
        let missing = [
            "--lighthouse",
            ENABLE_TRANSACTION_RELAY,
            "/tmp/pinned-lighthouse",
            "--dry-run",
        ]
        .map(str::to_owned);
        assert!(instance.plan(&missing).is_err());
    }

    #[test]
    fn refuses_unmanaged_redirected_or_earlier_layout_roots() {
        let sandbox = Sandbox::new("guard");
        let instance = &sandbox.instance;
        let _lock = instance.lock(true).unwrap();
        // An empty root is claimed; anything else needs the marker.
        assert!(!instance.claim_root().unwrap());
        assert!(instance.owned_root().unwrap());
        fs::remove_file(instance.root.join(ROOT_MARKER)).unwrap();
        fs::write(instance.root.join("other"), "").unwrap();
        assert!(instance.claim_root().is_err());
        fs::write(instance.root.join(ROOT_MARKER), &instance.label).unwrap();
        assert!(instance.owned_root().unwrap());
        fs::create_dir(instance.root.join("bin")).unwrap();
        assert_eq!(instance.refuse_legacy().unwrap_err().to_string(), LEGACY);
        let other = Instance::at(&sandbox.home, "-redirected", instance.uid, false);
        symlink(&sandbox.home, &other.root).unwrap();
        assert!(other.owned_root().is_err());
        assert!(!valid_instance("../other"));
        assert!(!valid_instance("-other"));
        assert!(valid_instance("test-1"));
    }

    #[test]
    fn each_installation_has_its_own_lock() {
        let sandbox = Sandbox::new("lock");
        let uid = sandbox.instance.uid;
        let first = Instance::at(&sandbox.home, "-first", uid, false);
        let second = Instance::at(&sandbox.home, "-second", uid, false);
        let _held = first.lock(true).unwrap();
        let _other = second.lock(true).unwrap();
        let again = File::open(&first.root).unwrap();
        assert!(matches!(again.try_lock(), Err(TryLockError::WouldBlock)));
        assert!(
            Instance::at(&sandbox.home, "-missing", uid, false)
                .lock(false)
                .is_err()
        );
    }

    #[test]
    fn an_installed_program_must_prove_its_installation() {
        let sandbox = Sandbox::new("bound");
        let home = sandbox.home.clone();
        let uid = sandbox.instance.uid;
        let named = Instance::at(&home, "-named", uid, false);
        let default = Instance::at(&home, "", uid, false);
        let program = |instance: &Instance| {
            let path = instance.generations().join("1-1/bin/litepulse");
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(instance.root.join(ROOT_MARKER), &instance.label).unwrap();
            fs::write(&path, "program").unwrap();
            path
        };
        let named_program = program(&named);
        let default_program = program(&default);
        let bound = bound_root(&named_program, uid).unwrap();
        assert_eq!(bound, Some((home.clone(), "-named".to_owned())));
        // A fresh shell's environment selects the default installation; the
        // named installation's program still manages only its own.
        let fresh = || Request::parse(Err(env::VarError::NotPresent), None).unwrap();
        let named_request = || Request::parse(Ok("named".to_owned()), None).unwrap();
        let (chosen, suffix) = resolve(fresh(), bound.clone(), Some(&home)).unwrap();
        assert_eq!(Instance::at(&chosen, &suffix, uid, false).root, named.root);
        assert_eq!(
            resolve(named_request(), bound.clone(), Some(&home))
                .unwrap()
                .1,
            "-named"
        );
        let other = Request::parse(Ok("other".to_owned()), None).unwrap();
        assert!(resolve(other, bound.clone(), Some(&home)).is_err());
        let elsewhere = Request::parse(
            Ok("named".to_owned()),
            Some(home.join("Library").into_os_string()),
        )
        .unwrap();
        assert!(resolve(elsewhere, bound, Some(&home)).is_err());
        let default_bound = bound_root(&default_program, uid).unwrap();
        assert_eq!(default_bound, Some((home.clone(), String::new())));
        assert!(resolve(named_request(), default_bound, Some(&home)).is_err());
        // A build or the mounted image is not bound to an installation.
        let build = home.join("build/bin/litepulse");
        fs::create_dir_all(build.parent().unwrap()).unwrap();
        fs::write(&build, "program").unwrap();
        assert_eq!(bound_root(&build, uid).unwrap(), None);
        assert_eq!(
            resolve(fresh(), None, Some(&home)).unwrap(),
            (home.clone(), String::new())
        );
        // A restore that dropped or changed the marker: the program refuses
        // rather than fall back to the default installation.
        fs::write(named.root.join(ROOT_MARKER), format!("{LABEL}-other")).unwrap();
        assert!(bound_root(&named_program, uid).is_err());
        fs::remove_file(named.root.join(ROOT_MARKER)).unwrap();
        let error = bound_root(&named_program, uid).unwrap_err().to_string();
        assert!(error.contains("marker is missing"), "{error}");
        // A managed-looking directory that is no installation name.
        let odd = home.join("Library/Application Support/LitePulse-Bad/bin/litepulse");
        fs::create_dir_all(odd.parent().unwrap()).unwrap();
        fs::write(&odd, "program").unwrap();
        assert!(bound_root(&odd, uid).is_err());
    }

    #[test]
    fn options_budgets_and_limits() {
        let compose = COMPOSE_LIGHTHOUSE
            .iter()
            .find(|(key, _)| *key == "LH_DB_BUDGET_MB")
            .unwrap();
        assert_eq!(compose.1, DEFAULT_BEACON_BUDGET_MIB.to_string());
        assert_eq!(BEACON_BUDGET_MAX_MIB, 4557);
        // The help text states the limits the constants define.
        let help = HELP.split_whitespace().collect::<Vec<_>>().join(" ");
        for stated in [
            format!("(default {DEFAULT_BEACON_BUDGET_MIB}, at most {BEACON_BUDGET_MAX_MIB},"),
            format!("{STARTUP_WAIT_FLAG} seconds (default {DEFAULT_STARTUP_WAIT_SECONDS})"),
            format!("{BEACON_BUDGET_FLAG} MIB"),
        ] {
            assert!(help.contains(&stated), "{stated}");
        }
        let take = |args: &[&str]| {
            take_options(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>())
        };
        let (rest, options) = take(&[
            "--dry-run",
            BEACON_BUDGET_FLAG,
            "3000",
            STARTUP_WAIT_FLAG,
            "600",
        ])
        .unwrap();
        assert_eq!(rest, ["--dry-run"]);
        assert_eq!(
            options,
            Options {
                beacon_budget_mib: Some(3000),
                startup_wait: Some(Duration::from_secs(600)),
            }
        );
        for bad in [
            &[BEACON_BUDGET_FLAG][..],
            &[BEACON_BUDGET_FLAG, "0"],
            &[BEACON_BUDGET_FLAG, "4558"],
            &[STARTUP_WAIT_FLAG, "0"],
            &[STARTUP_WAIT_FLAG, "1", STARTUP_WAIT_FLAG, "1"],
        ] {
            assert!(take(bad).is_err(), "{bad:?}");
        }
        let sandbox = Sandbox::new("budget");
        let instance = &sandbox.instance;
        let plan = |extra: &[&str]| {
            let args: Vec<String> = ["--lighthouse", "/tmp/pinned-lighthouse", "--dry-run"]
                .iter()
                .chain(extra)
                .map(|arg| arg.to_string())
                .collect();
            instance
                .plan(&args)
                .map(|(_, settings, _)| settings.beacon_budget_mib)
        };
        assert_eq!(plan(&[]).unwrap(), DEFAULT_BEACON_BUDGET_MIB);
        assert_eq!(plan(&[BEACON_BUDGET_FLAG, "3000"]).unwrap(), 3000);
        fs::create_dir_all(instance.data()).unwrap();
        let mut saved = SavedRecord {
            record: Record::default(),
            transaction_relay: false,
            beacon_budget_mib: 3000,
        };
        fs::write(instance.retained_record(), saved.json().to_string()).unwrap();
        assert_eq!(plan(&[]).unwrap(), 3000);
        saved.beacon_budget_mib = 0;
        fs::write(instance.retained_record(), saved.json().to_string()).unwrap();
        assert!(plan(&[]).is_err());

        assert_eq!(INSTANCE_MAX, 203);
        assert!(valid_instance(&"a".repeat(INSTANCE_MAX)));
        assert!(!valid_instance(&"a".repeat(INSTANCE_MAX + 1)));
        let options =
            |args: &[&str]| logs_options(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        assert_eq!(options(&[]).unwrap(), (false, None));
        assert_eq!(options(&["-f", "-n", "0"]).unwrap(), (true, Some(0)));
        for bad in [&["-n"][..], &["-n", "x"], &["-f", "-f"], &["-x"]] {
            assert!(options(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            shell_quote("/Users/a b/Library/Application Support/LitePulse/bin/litepulse"),
            "'/Users/a b/Library/Application Support/LitePulse/bin/litepulse'"
        );
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert!(valid_generation("1765000000000000000-4242"));
        for bad in ["", "1--2", "1-", "-1", "1 2", "a", "preview"] {
            assert!(!valid_generation(bad), "{bad}");
        }
    }

    #[test]
    fn the_unload_wait_covers_each_plists_exit_timeout() {
        let sandbox = Sandbox::new("exit-timeout");
        let instance = &sandbox.instance;
        for (label, text) in instance.labels().iter().zip(instance.plists().unwrap()) {
            let timeout = instance.exit_timeout(label);
            assert!(text.contains(&format!(
                "<key>ExitTimeOut</key><integer>{timeout}</integer>"
            )));
        }
        assert_eq!(instance.exit_timeout(&instance.labels()[1]), 180);
        assert_eq!(RPC_EXIT_TIMEOUT_SECONDS, 20);
    }

    #[test]
    fn launchd_reports_are_parsed_and_owned_jobs_recognised() {
        let sandbox = Sandbox::new("jobs");
        let instance = &sandbox.instance;
        let [rpc, beacon] = instance.labels();
        let print = |label: &str, state: &str, arguments: &[&str]| {
            let arguments: String = arguments.iter().map(|a| format!("\t\t{a}\n")).collect();
            let text = format!(
                "gui/501/{label} = {{\n\tpath = {}\n\tstate = {state}\n\tprogram = /bin/sh\n\
                 \targuments = {{\n{arguments}\t}}\n\tpid = 41\n\truns = 6\n}}",
                instance.plist(label).display()
            );
            Job::parse(&text, &instance.plist(label)).unwrap()
        };
        let [rpc_args, beacon_args] = instance.script_arguments();
        let rpc_args: Vec<&str> = rpc_args.iter().map(String::as_str).collect();
        let beacon_args: Vec<&str> = beacon_args.iter().map(String::as_str).collect();
        let job = print(&rpc, "running", &rpc_args);
        assert!(job.running && !job.stopping);
        assert_eq!((job.pid, job.runs), (Some(41), Some(6)));
        assert!(job.description.contains("runs 6"));
        assert!(instance.runs_our_program(&rpc, &job));
        assert!(!instance.runs_our_program(&beacon, &job));
        assert!(instance.runs_our_program(&beacon, &print(&beacon, "running", &beacon_args)));
        assert!(
            !instance.runs_our_program(&rpc, &print(&rpc, "running", &["/bin/sh", "/tmp/x.sh"]))
        );
        assert!(print(&rpc, "SIGTERMed", &rpc_args).stopping);
        let text = format!(
            "\tpath = {}\n\tstate = running\n\tpid = 0\n",
            instance.plist(&rpc).display()
        );
        let idle = Job::parse(&text, &instance.plist(&rpc)).unwrap();
        assert!(!idle.running && idle.pid.is_none());
        assert!(Job::parse(&text, Path::new("/tmp/other.plist")).is_none());

        assert_eq!(domain_state(true, ""), Some(true));
        assert_eq!(
            domain_state(
                false,
                "Bad request.\nCould not find domain for port identifier: 0"
            ),
            Some(false)
        );
        assert_eq!(domain_state(false, "Operation not permitted"), None);
        assert_eq!(
            parse_home("NFSHomeDirectory: /Users/me\n"),
            Some(PathBuf::from("/Users/me"))
        );
        assert_eq!(
            parse_home("NFSHomeDirectory:\n /Users/a long name\n"),
            Some(PathBuf::from("/Users/a long name"))
        );
        assert_eq!(parse_home("No such key: NFSHomeDirectory"), None);
    }

    #[test]
    fn startup_is_proved_by_the_candidates_own_listening_processes() {
        assert_eq!(lsof_pids("p41\nfcwd\np42\n"), [41, 42]);
        assert_eq!(
            lsof_names("p41\nftxt\nn/usr/lib/dyld\nftxt\nn/Users/me/gen/bin/litepulse\n"),
            [
                PathBuf::from("/usr/lib/dyld"),
                PathBuf::from("/Users/me/gen/bin/litepulse")
            ]
        );
        assert_eq!(
            lsof_address("127.0.0.1:8545".parse().unwrap()),
            "TCP@127.0.0.1:8545"
        );
        assert_eq!(
            lsof_address("[::1]:8545".parse().unwrap()),
            "TCP@[::1]:8545"
        );
        assert!(only_listener(&[41], 41));
        // Another LitePulse on the port, alone or beside the candidate.
        assert!(!only_listener(&[77], 41));
        assert!(!only_listener(&[41, 77], 41));
        assert!(!only_listener(&[], 41));
    }

    #[test]
    fn subprocesses_end_at_their_deadline() {
        let started = Instant::now();
        let error = output_until(
            Command::new("/bin/sleep").arg("5"),
            Some(started + Duration::from_millis(100)),
        )
        .unwrap_err();
        assert!(error.to_string().contains("did not finish in time"));
        assert!(started.elapsed() < Duration::from_secs(5));
        let output = output_until(
            Command::new("/bin/sh").args(["-c", "echo out; echo err >&2"]),
            Some(Instant::now() + Duration::from_secs(5)),
        )
        .unwrap();
        assert_eq!(
            (output.stdout.as_slice(), output.stderr.as_slice()),
            (&b"out\n"[..], &b"err\n"[..])
        );
    }

    #[test]
    fn successful_bootout_does_not_mean_the_job_is_gone() {
        let job = |state: &str| Job {
            running: false,
            pid: None,
            stopping: true,
            runs: None,
            program: None,
            arguments: Vec::new(),
            description: state.to_owned(),
        };
        let mut reports = [job("SIGTERMed"), job("SIGTERMed")].into_iter();
        let mut pauses = 0;
        wait_for_unload(
            "isolated.beacon",
            || Ok(reports.next()),
            Instant::now() + Duration::from_secs(30),
            || pauses += 1,
        )
        .unwrap();
        assert_eq!(pauses, 2);
        let error = wait_for_unload(
            "isolated.rpc",
            || Ok(Some(job("SIGTERMed, pid 41"))),
            Instant::now(),
            || panic!("expired deadline should end the wait"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("isolated.rpc: SIGTERMed"));
    }

    #[test]
    fn the_launcher_reads_every_setting_and_keeps_its_schedule_across_restarts() {
        let sandbox = Sandbox::new("launcher");
        let instance = &sandbox.instance;
        let generation = instance.generations().join("1-1");
        let [_, beacon] = instance
            .scripts(&generation, &Record::default(), &settings(false))
            .unwrap();
        for line in beacon
            .lines()
            .filter_map(|line| line.strip_prefix("export "))
        {
            let name = line.split('=').next().unwrap();
            assert!(LAUNCHER.contains(&format!("${{{name}")), "{name}");
        }

        // A stand-in lighthouse that records its arguments and exits at once,
        // so every check must happen between restarts.
        let home = &sandbox.home;
        let calls = home.join("calls");
        let program = home.join("lighthouse");
        fs::write(
            &program,
            format!("#!/bin/sh\necho \"$*\" >> '{}'\n", calls.display()),
        )
        .unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let data = home.join("data");
        fs::create_dir(&data).unwrap();
        // Sparse: one MiB of logical length with almost nothing allocated,
        // which LitePulse's disk guard counts and `du` does not.
        File::create(data.join("sparse"))
            .unwrap()
            .set_len(MIB)
            .unwrap();
        let logs = home.join("logs");
        fs::create_dir(&logs).unwrap();
        let big = vec![b'x'; 2 * MIB as usize];
        fs::write(logs.join("litepulse.log"), &big).unwrap();
        fs::write(logs.join("other.log"), &big).unwrap();
        fs::write(home.join("elsewhere.log"), &big).unwrap();
        symlink(home.join("elsewhere.log"), logs.join("lighthouse.log")).unwrap();
        let launcher = home.join("lighthouse-run.sh");
        fs::write(&launcher, LAUNCHER).unwrap();
        let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let mut child = Command::new("/bin/sh")
            .arg(&launcher)
            .env("LH_BINARY", &program)
            .env("LH_DATADIR", &data)
            .env("LH_HTTP_PORT", port.to_string())
            .env("LH_CHECK_SECONDS", "1")
            .env("LH_DATADIR_BUDGET_BYTES", "1000")
            .env("LH_LOG_DIR", &logs)
            .env("LH_LOG_NAMES", LOG_NAMES.join(" "))
            .env("LH_LOG_LIMIT_MB", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Each restart takes the launcher's 5 s pause, and a start that
        // outlives `kill -0` its 10 s poll; allow several of both.
        let deadline = Instant::now() + Duration::from_secs(120);
        let starts = || fs::read_to_string(&calls).unwrap_or_default();
        while starts().lines().count() < 2 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(100));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        let starts = starts();
        let starts: Vec<_> = starts.lines().collect();
        assert!(!starts[0].contains("--purge-db"), "{starts:?}");
        assert!(starts[1].contains("--purge-db"), "{starts:?}");
        let size = |path: &Path| fs::symlink_metadata(path).unwrap().len();
        assert_eq!(size(&logs.join("litepulse.log")), 0);
        assert_eq!(size(&logs.join("litepulse.log.1")), 2 * MIB);
        assert_eq!(size(&logs.join("other.log")), 2 * MIB);
        assert_eq!(size(&home.join("elsewhere.log")), 2 * MIB);
        assert!(!logs.join("lighthouse.log.1").exists());
        assert!(!logs.join("litepulse.log.1.tmp").exists());
    }

    #[test]
    fn lighthouse_is_run_only_by_absolute_path() {
        let error = check_lighthouse(Path::new("sh")).unwrap_err().to_string();
        assert!(error.contains("absolute path"), "{error}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_missing_gui_domain_explains_the_desktop_requirement() {
        let mut sandbox = Sandbox::new("missing-gui");
        sandbox.instance.domain = "gui/18446744073709551616".to_owned();
        let error = sandbox.instance.check_domain().unwrap_err().to_string();
        assert!(error.contains("logged-in desktop account"), "{error}");
    }
}
