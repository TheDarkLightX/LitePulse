//! Per-user macOS LaunchAgents for the loopback LitePulse stack.

use std::{
    fs::{DirBuilder, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    time::{SystemTime, UNIX_EPOCH},
};

use litepulse::disk::{DEFAULT_EXECUTION_LIMIT, DEFAULT_TOTAL_LIMIT};

use super::*;

const LABEL: &str = "io.github.thedarklightx.litepulse";
const MARKER: &str = "<!-- Written by LitePulse's launchd installer. -->";
/// Each plist names the install that published it, as service.json does, so a
/// replacement interrupted between renames is detected rather than trusted.
const GENERATION: (&str, &str) = ("<!-- LitePulse install generation: ", " -->");
const ROOT_MARKER: &str = ".litepulse-launchd";
const LIGHTHOUSE_BUILD: &str = "Lighthouse-Pulse/v2.5.1-e671e9d";
const NOT_INSTALLED: &str = "LitePulse has no LaunchAgent installation here";
const INTERRUPTED: &str = "service.json and the LaunchAgents come from different installs: an \
     install was interrupted. Run the same `litepulse service install` command again.";
const LAUNCHCTL: &str = "/bin/launchctl";

/// The longest file name macOS accepts, in bytes (`NAME_MAX` in
/// <sys/syslimits.h>).
const NAME_MAX: usize = 255;
/// The instance name is longest in the Beacon plist's file name,
/// `LABEL-NAME.beacon.plist`, so this keeps every managed name within NAME_MAX.
const INSTANCE_MAX: usize = NAME_MAX - LABEL.len() - "-".len() - ".beacon.plist".len();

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

/// The re-checkpoint threshold of the Compose stack (COMPOSE_LIGHTHOUSE's
/// LH_DB_BUDGET_MB), in the launcher's `du -m` units, MiB.
const DEFAULT_BEACON_BUDGET_MIB: u64 = 2000;
const MIB: u64 = 1 << 20;
/// LitePulse stops when execution plus Lighthouse data exceed its total disk
/// limit (disk::DEFAULT_TOTAL_LIMIT, 8 GB), and the execution store alone may
/// reach disk::DEFAULT_EXECUTION_LIMIT (3 GiB). A larger Beacon budget could
/// trip the total guard before the launcher re-checkpoints, and every RPC
/// restart would then fail the same check.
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

const HELP: &str = "\
Usage: litepulse service COMMAND

  install [--lighthouse FILE] [--network NAME] [--listen IP:PORT]
          [--engine-port PORT] [--beacon-port PORT] [--p2p-port PORT]
          [--enable-transaction-relay | --no-transaction-relay]
          [--beacon-db-budget-mib MIB] [--dry-run] [--wait [SECONDS]]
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
Lighthouse keeps its database across restarts and re-checkpoints when the
database passes --beacon-db-budget-mib (default 2000, at most 4557, so that
LitePulse's 8 GB total disk limit is not reached first). The choice is saved.
An upgrade with --wait keeps the previous programs until both new agents
answer, and restores them if either does not.
Status reports readiness, the Beacon node and a verified balance. Uninstall
keeps data unless --purge is supplied. Logs shows tail's default line count
unless -n is given. An installed program manages its own installation.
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
            let saved = instance.installed(true)?;
            println!(
                "Configured transaction relay: {}",
                relay_status(saved.transaction_relay)
            );
            instance.status(&saved.record, wait)
        }
        Some("start" | "stop" | "restart") if args.is_empty() => {
            let action = command.unwrap();
            let _lock = instance.lock(false)?;
            // Stop also serves an interrupted install; starting needs one
            // complete generation.
            instance.installed(action != "stop")?;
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

/// Removes the launchd-only Beacon budget option and returns the rest.
fn take_budget(args: &[String]) -> Result<(Vec<String>, Option<u64>), Box<dyn Error>> {
    let mut rest = Vec::new();
    let mut budget = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg != BEACON_BUDGET_FLAG {
            rest.push(arg.clone());
            continue;
        }
        let value = args
            .next()
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| format!("{BEACON_BUDGET_FLAG} needs a whole number of MiB"))?;
        if budget.is_some_and(|previous| previous != value) {
            return Err(format!("Give {BEACON_BUDGET_FLAG} once").into());
        }
        budget = Some(check_budget(value)?);
    }
    Ok((rest, budget))
}

fn valid_generation(text: &str) -> bool {
    !text.is_empty()
        && !text.contains("--")
        && !text.ends_with('-')
        && text.bytes().all(|c| c.is_ascii_digit() || c == b'-')
}

fn new_generation() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos());
    format!("{nanos}-{}", std::process::id())
}

fn plist_generation(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|line| line.strip_prefix(GENERATION.0)?.strip_suffix(GENERATION.1))
}

fn plist_disables_relay(text: &str) -> bool {
    let flag = format!("<string>{DISABLE_TRANSACTION_RELAY}</string>");
    text.lines().any(|line| line.trim() == flag)
}

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

struct SavedRecord {
    record: Record,
    transaction_relay: bool,
    beacon_budget_mib: u64,
    generation: Option<String>,
}

impl SavedRecord {
    fn read(layout: &Layout) -> Result<Option<Self>, Box<dyn Error>> {
        let Some(value) = Record::read_json(layout)? else {
            return Ok(None);
        };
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
        let generation = match value.get("generation") {
            None => None,
            Some(value) => Some(
                value
                    .as_str()
                    .filter(|text| valid_generation(text))
                    .ok_or(INVALID_RECORD)?
                    .to_owned(),
            ),
        };
        Ok(Some(Self {
            record,
            transaction_relay,
            beacon_budget_mib,
            generation,
        }))
    }

    fn json(&self) -> Value {
        let mut value = self.record.json();
        value["transactionRelay"] = json!(self.transaction_relay);
        value["beaconDbBudgetMib"] = json!(self.beacon_budget_mib);
        if let Some(generation) = &self.generation {
            value["generation"] = json!(generation);
        }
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
        .join(format!("LitePulse{suffix}"))
}

/// The installation an installed program belongs to, as (home, suffix): its
/// executable is ROOT/bin/litepulse and ROOT carries the managed marker. A
/// program elsewhere, such as a build or the mounted image, is unbound.
fn bound_root(executable: &Path, uid: u32) -> Result<Option<(PathBuf, String)>, Box<dyn Error>> {
    let Ok(executable) = executable.canonicalize() else {
        return Ok(None);
    };
    let Some(bin) = executable
        .parent()
        .filter(|_| executable.ends_with("bin/litepulse"))
    else {
        return Ok(None);
    };
    let Some(root) = bin.parent() else {
        return Ok(None);
    };
    let marker = root.join(ROOT_MARKER);
    if !regular_file(&marker, uid)? {
        return Ok(None);
    }
    let unmanaged = || format!("{} is not a LitePulse-managed directory", root.display());
    let label = fs::read_to_string(&marker)?;
    let suffix = label
        .strip_prefix(LABEL)
        .filter(|suffix| suffix.is_empty() || suffix.strip_prefix('-').is_some_and(valid_instance))
        .ok_or_else(unmanaged)?;
    let home = root
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or_else(unmanaged)?;
    if root_of(home, suffix) != root {
        return Err(unmanaged().into());
    }
    Ok(Some((home.to_owned(), suffix.to_owned())))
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

struct Instance {
    layout: Layout,
    library: PathBuf,
    root: PathBuf,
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
        // HOME only selects the default home and says whether launchd scans
        // the chosen one at login, so an unusable HOME is treated as unset.
        let login_home = env::var_os("HOME").and_then(|home| absolute_directory(home.into()).ok());
        let bound = bound_root(&env::current_exe()?, uid)?;
        let (home, suffix) = resolve(request, bound, login_home.as_deref())?;
        if !directory(&home, uid)? {
            return Err("The installation home is missing".into());
        }
        let session_only = login_home.as_deref() != Some(home.as_path());
        Ok(Self::at(&home, &suffix, uid, session_only))
    }

    fn at(home: &Path, suffix: &str, uid: u32, session_only: bool) -> Self {
        let library = home.join("Library");
        let root = root_of(home, suffix);
        let layout = Layout {
            scope: Scope::User,
            executable: root.join("bin/litepulse"),
            lib: root.join("lib"),
            data: root.join("data"),
            units: library.join("LaunchAgents"),
        };
        Self {
            layout,
            library,
            root,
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
        self.layout.units.join(format!("{label}.plist"))
    }

    fn log_directory(&self) -> PathBuf {
        self.root.join("logs")
    }

    fn log_paths(&self) -> [PathBuf; 2] {
        [
            self.log_directory().join("litepulse.log"),
            self.log_directory().join("lighthouse.log"),
        ]
    }

    // All instances in this home share an advisory lock on Library's inode.
    // The directory is outside every purge target and needs no lock file.
    fn lock(&self, create: bool) -> Result<File, Box<dyn Error>> {
        if create {
            ensure_directory(&self.library, self.uid)?;
        } else if !directory(&self.library, self.uid)? {
            return Err(NOT_INSTALLED.into());
        }
        let file = File::open(&self.library)?;
        file.lock()?;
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

    /// The managed plist's text, or None when it is absent.
    fn owned_plist_text(&self, label: &str) -> Result<Option<String>, Box<dyn Error>> {
        if !directory(&self.layout.units, self.uid)? {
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

    fn check_record_path(&self) -> Result<(), Box<dyn Error>> {
        if directory(&self.layout.data, self.uid)? {
            regular_file(&self.layout.record(), self.uid)?;
        }
        Ok(())
    }

    /// The saved record of a complete installation. With `consistent`, the
    /// record and both plists must come from one install, and the RPC plist's
    /// relay flag must match the record, which status reports.
    fn installed(&self, consistent: bool) -> Result<SavedRecord, Box<dyn Error>> {
        if !self.owned_root()? {
            return Err(NOT_INSTALLED.into());
        }
        let mut texts = Vec::new();
        for label in self.labels() {
            texts.push(self.owned_plist_text(&label)?.ok_or(NOT_INSTALLED)?);
        }
        self.check_record_path()?;
        let saved = SavedRecord::read(&self.layout)?.ok_or(NOT_INSTALLED)?;
        saved.record.validate(false)?;
        if consistent
            && (texts
                .iter()
                .any(|text| plist_generation(text) != saved.generation.as_deref())
                || plist_disables_relay(&texts[0]) == saved.transaction_relay)
        {
            return Err(INTERRUPTED.into());
        }
        Ok(saved)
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

    fn job(&self, label: &str) -> Result<Option<Job>, Box<dyn Error>> {
        let target = format!("{}/{label}", self.domain);
        let output = Command::new(LAUNCHCTL).args(["print", &target]).output()?;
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

    /// Whether a loaded job runs this installation's programs, for a job whose
    /// plist was removed while it stayed loaded. Job::parse has already
    /// matched its recorded plist path.
    fn runs_our_program(&self, label: &str, job: &Job) -> Result<bool, Box<dyn Error>> {
        let path = |p: &Path| p.to_str().map(str::to_owned).ok_or("Unsupported path");
        let ours = if *label == self.labels()[0] {
            job.arguments.first() == Some(&path(&self.layout.executable)?)
        } else {
            job.arguments == ["/bin/sh".to_owned(), path(&self.layout.launcher())?]
        };
        Ok(ours
            && job
                .program
                .as_ref()
                .is_none_or(|program| Some(program) == job.arguments.first()))
    }

    fn load(&self, label: &str) -> Result<bool, Box<dyn Error>> {
        if !self.owned_plist(label)? {
            return Err(NOT_INSTALLED.into());
        }
        if let Some(job) = self.job(label)? {
            if !job.stopping {
                return Ok(false);
            }
            self.wait_for_removal(label)?;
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

    fn unload(&self, label: &str) -> Result<(), Box<dyn Error>> {
        let Some(job) = self.job(label)? else {
            return Ok(());
        };
        // A job launchd is already terminating needs no second bootout; a
        // retry after an expired wait resumes waiting for the first one.
        if !job.stopping {
            if !self.owned_plist(label)? && !self.runs_our_program(label, &job)? {
                return Err(format!("refusing to unload {label} without its managed plist").into());
            }
            run(Command::new(LAUNCHCTL).args(["bootout", &format!("{}/{label}", self.domain)]))?;
        }
        // bootout can return while launchd still lists a terminating job.
        // Wait for removal before a restart or install reuses the label.
        self.wait_for_removal(label)
    }

    fn wait_for_removal(&self, label: &str) -> Result<(), Box<dyn Error>> {
        let window = Duration::from_secs(self.exit_timeout(label)) * UNLOAD_WINDOWS;
        wait_for_unload(
            label,
            || self.job(label),
            Instant::now() + window,
            || thread::sleep(UNLOAD_POLL),
        )
    }

    fn stop(&self) -> Result<(), Box<dyn Error>> {
        for label in self.labels().iter().rev() {
            self.unload(label)?;
        }
        Ok(())
    }

    fn plan(&self, args: &[String]) -> Result<(Plan, u64), Box<dyn Error>> {
        self.check_record_path()?;
        let (args, budget) = take_budget(args)?;
        let (record, transaction_relay, saved_budget) = match SavedRecord::read(&self.layout)? {
            Some(saved) => (
                Some(saved.record),
                saved.transaction_relay,
                saved.beacon_budget_mib,
            ),
            None => (None, false, DEFAULT_BEACON_BUDGET_MIB),
        };
        let plan = plan_with_record(&self.layout, &args, record, Some(transaction_relay))?;
        Ok((plan, budget.unwrap_or(saved_budget)))
    }

    /// The staged file names and their destinations, in publication order.
    /// Only the RPC plist decides whether relay runs at the next login, so it
    /// is published first when it turns relay off and last when it turns
    /// relay on: an interrupted install never leaves relay enabled that the
    /// requested choice disables. The generation check reports the mix.
    fn publication(&self, transaction_relay: bool) -> Vec<(&'static str, PathBuf)> {
        let [rpc, beacon] = self.labels();
        let rpc = ("rpc.plist", self.plist(&rpc));
        let mut files = vec![
            ("litepulse", self.layout.executable.clone()),
            ("lighthouse", self.layout.lighthouse()),
            ("launcher", self.layout.launcher()),
            ("beacon.plist", self.plist(&beacon)),
            ("service.json", self.layout.record()),
        ];
        if transaction_relay {
            files.push(rpc);
        } else {
            files.insert(0, rpc);
        }
        files
    }

    fn install(&self, args: &[String]) -> Result<i32, Box<dyn Error>> {
        let layout = &self.layout;
        // Preview is read-only and works without a launchd GUI session.
        if args.iter().any(|arg| arg == "--dry-run") {
            self.owned_root()?;
            let (plan, budget) = self.plan(args)?;
            let settings = Settings {
                transaction_relay: plan.transaction_relay.unwrap_or(false),
                beacon_budget_mib: budget,
            };
            let plists = self.plists(&plan.record, &settings, None)?;
            for (label, plist) in self.labels().iter().zip(plists) {
                println!("# {}\n{plist}", self.plist(label).display());
            }
            return Ok(0);
        }
        let lock = self.lock(true)?;
        let existing = self.owned_root()?;
        if directory(&layout.lib, self.uid)? {
            regular_file(&layout.lighthouse(), self.uid)?;
        }
        let (plan, budget) = self.plan(args)?;
        let settings = Settings {
            transaction_relay: plan.transaction_relay.unwrap_or(false),
            beacon_budget_mib: budget,
        };
        let generation = new_generation();
        let plists = self.plists(&plan.record, &settings, Some(&generation))?;
        self.check_domain()?;
        run(Command::new("/usr/bin/perl").args(["-MIO::Socket::INET", "-e", "1"]))?;
        let executable = env::current_exe()?;
        // Name both programs by absolute path: a bare name would make
        // Command search PATH instead of reading the file checked here.
        let lighthouse = std::path::absolute(&plan.lighthouse)?;
        validate_arm64(&executable)?;
        check_lighthouse(&lighthouse)?;
        let labels = self.labels();
        let mut loaded = [false; 2];
        for (i, label) in labels.iter().enumerate() {
            let owned = self.owned_plist(label)?;
            loaded[i] = self.job(label)?.is_some();
            if loaded[i] && !(existing && owned) {
                return Err(format!("the launchd label {label} is already in use").into());
            }
        }
        if !loaded.iter().any(|&active| active) {
            check_ports(&plan.record)?;
        }

        let secret = layout.secret();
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

        ensure_directory(&self.library.join("Application Support"), self.uid)?;
        if !existing {
            ensure_directory(&self.root, self.uid)?;
            let marker = self.root.join(ROOT_MARKER);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(marker)?;
            file.write_all(self.label.as_bytes())?;
        }
        for dir in [
            self.root.join("bin"),
            layout.lib.clone(),
            layout.data.clone(),
            layout.units.clone(),
            self.log_directory(),
            layout.data.join("litepulse"),
            layout.data.join("lighthouse"),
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

        let mut update = Update::new(&self.root)?;
        let stage = update.stage.clone();
        place(&executable, &stage.join("litepulse"))?;
        place(&lighthouse, &stage.join("lighthouse"))?;
        // Check the staged copy itself: it is the file that is installed.
        validate_arm64(&stage.join("litepulse"))?;
        check_lighthouse(&stage.join("lighthouse"))?;
        write(&stage.join("launcher"), LAUNCHER.as_bytes(), 0o600)?;
        let saved = SavedRecord {
            record: plan.record,
            transaction_relay: settings.transaction_relay,
            beacon_budget_mib: settings.beacon_budget_mib,
            generation: Some(generation),
        };
        write(
            &stage.join("service.json"),
            format!("{:#}\n", saved.json()).as_bytes(),
            0o600,
        )?;
        for (name, plist) in ["rpc.plist", "beacon.plist"].into_iter().zip(&plists) {
            let path = stage.join(name);
            write(&path, plist.as_bytes(), 0o600)?;
            run(Command::new("/usr/bin/plutil")
                .args(["-lint", "--"])
                .arg(path))?;
        }
        update.prepare(self.publication(settings.transaction_relay), self.uid)?;

        let started = Instant::now();
        let replacing = update.replaces();
        let result = (|| {
            self.stop()?;
            check_ports(&saved.record)?;
            update.commit()?;
            self.start()?;
            // An accepted bootstrap does not mean the programs run: keep
            // the previous files until both agents answer.
            match plan.wait {
                Some(wait) if replacing => self.await_agents(&saved.record, wait, started),
                _ => Ok(()),
            }
        })();
        if let Err(error) = result {
            if update.progress > 0 {
                self.stop().map_err(|stop| {
                    format!("{error}; rollback could not unload the candidate: {stop}")
                })?;
                update.restore().map_err(|restore| {
                    format!("{error}; rollback could not restore the files: {restore}")
                })?;
            }
            for (label, was_loaded) in labels.iter().zip(loaded) {
                if was_loaded {
                    self.load(label).map_err(|restore| {
                        format!("{error}; could not reload {label}: {restore}")
                    })?;
                }
            }
            return Err(error);
        }
        update.progress = 0;
        drop(update);
        drop(lock);
        if self.session_only {
            println!(
                "Loaded both LitePulse LaunchAgents for this login session only. Their plists \
                 are outside this login's LaunchAgents folder, so they do not start at the \
                 next login."
            );
        } else {
            println!("Loaded both LitePulse LaunchAgents. They start at user login.");
        }
        if replacing && plan.wait.is_none() {
            println!(
                "Without --wait the previous programs were removed once launchd accepted both agents."
            );
        }
        println!(
            "RPC endpoint: http://{}\nTransaction relay: {}\nCheck: {} service status",
            saved.record.listen,
            relay_status(settings.transaction_relay),
            shell_quote(&layout.executable.to_string_lossy())
        );
        if let Some(WaitLimit(limit)) = plan.wait {
            let rest = limit.map(|limit| limit.saturating_sub(started.elapsed()));
            self.status(&saved.record, Some(WaitLimit(rest)))
        } else {
            Ok(0)
        }
    }

    /// Waits within the caller's --wait budget until LitePulse answers /ready
    /// and the local Beacon REST port answers as the pinned Lighthouse build.
    /// Either agent leaving launchd, or the RPC process exiting and being
    /// restarted, fails at once. Sync to a verified read is status's wait.
    fn await_agents(
        &self,
        record: &Record,
        WaitLimit(limit): WaitLimit,
        started: Instant,
    ) -> Result<(), Box<dyn Error>> {
        let labels = self.labels();
        let beacon = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), record.beacon_port);
        loop {
            for label in &labels {
                let job = self
                    .job(label)?
                    .ok_or_else(|| format!("launchd unloaded {label} during startup"))?;
                if job.runs.is_some_and(|runs| runs > 1) && *label == labels[0] {
                    return Err(
                        format!("{label} exited during startup ({})", job.description).into(),
                    );
                }
            }
            let rpc = readiness(record.listen).is_ok();
            let lighthouse = exchange(
                beacon,
                "GET /eth/v1/node/version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                BEACON_DEADLINE,
            )
            .is_ok_and(|answer| answer.code == 200 && names_build(&answer.body));
            if rpc && lighthouse {
                return Ok(());
            }
            if limit.is_some_and(|limit| started.elapsed() >= limit) {
                return Err(format!(
                    "the new agents did not answer within --wait (LitePulse {}, Lighthouse {})",
                    if rpc { "answered" } else { "silent" },
                    if lighthouse { "answered" } else { "silent" },
                )
                .into());
            }
            thread::sleep(STATUS_POLL_INTERVAL);
        }
    }

    fn status(&self, record: &Record, wait: Option<WaitLimit>) -> Result<i32, Box<dyn Error>> {
        self.check_domain()?;
        poll_status_with(record, wait, true, || {
            let mut states = Vec::new();
            for label in self.labels() {
                let job = self.job(&label)?;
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
        self.installed(false)?;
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

    fn uninstall(&self, purge: bool) -> Result<i32, Box<dyn Error>> {
        let _lock = self.lock(false)?;
        if !self.owned_root()? {
            return Err(NOT_INSTALLED.into());
        }
        // Without a GUI session (after logout, over SSH) launchd has no
        // Aqua domain for this user, so neither agent is loaded.
        let session = self.domain()?;
        for label in self.labels() {
            self.owned_plist(&label)?;
            if session {
                self.job(&label)?;
            }
        }
        if session {
            self.stop()?;
        } else {
            println!("No GUI session for this user: neither LaunchAgent is loaded.");
        }
        for label in self.labels() {
            if self.owned_plist(&label)? {
                fs::remove_file(self.plist(&label))?;
            }
        }
        if purge {
            fs::remove_dir_all(&self.root)?;
            println!(
                "Removed LitePulse LaunchAgents and {}.",
                self.root.display()
            );
        } else {
            for dir in [self.root.join("bin"), self.layout.lib.clone()] {
                directory(&dir, self.uid)?;
            }
            for program in [
                &self.layout.executable,
                &self.layout.lighthouse(),
                &self.layout.launcher(),
            ] {
                if regular_file(program, self.uid)? {
                    fs::remove_file(program)?;
                }
            }
            println!(
                "Removed both LaunchAgents and programs. Kept data and logs in {}.",
                self.root.display()
            );
        }
        Ok(0)
    }

    fn plists(
        &self,
        record: &Record,
        settings: &Settings,
        generation: Option<&str>,
    ) -> Result<[String; 2], Box<dyn Error>> {
        let layout = &self.layout;
        let (network, checkpoint) = record.consensus();
        let [rpc, beacon] = self.labels();
        let [rpc_log, beacon_log] = self.log_paths();
        let path = |p: &Path| -> Result<String, Box<dyn Error>> {
            p.to_str()
                .filter(|v| !v.chars().any(char::is_control))
                .map(str::to_owned)
                .ok_or_else(|| format!("Unsupported path: {}", p.display()).into())
        };
        let mut rpc_args = vec![
            path(&layout.executable)?,
            "--network".into(),
            record.network.params().name.into(),
            "--listen".into(),
            record.listen.to_string(),
            "--beacon".into(),
            record.beacon_url(),
            "--datadir".into(),
            path(&layout.data.join("litepulse"))?,
            "--disk.watch".into(),
            path(&layout.data.join("lighthouse"))?,
            "--authrpc.listen".into(),
            format!("127.0.0.1:{}", record.engine_port),
            "--authrpc.jwtsecret".into(),
            path(&layout.secret())?,
        ];
        if !settings.transaction_relay {
            rpc_args.push(DISABLE_TRANSACTION_RELAY.into());
        }
        let beacon_args = ["/bin/sh".into(), path(&layout.launcher())?];
        let beacon_env = [
            ("LH_BINARY", path(&layout.lighthouse())?),
            ("LH_DATADIR", path(&layout.data.join("lighthouse"))?),
            ("LH_NETWORK", network.into()),
            ("LH_CHECKPOINT_URL", checkpoint.into()),
            (
                "LH_EXECUTION_ENDPOINT",
                format!("http://127.0.0.1:{}", record.engine_port),
            ),
            ("LH_JWT", path(&layout.secret())?),
            ("LH_HTTP_ADDRESS", "127.0.0.1".into()),
            ("LH_HTTP_PORT", record.beacon_port.to_string()),
            ("LH_P2P_PORT", record.p2p_port.to_string()),
            ("LH_DISCOVERY_ON_START", "true".into()),
            ("LH_LOG_DIR", path(&self.log_directory())?),
            ("LH_LOG_LIMIT_MB", LOG_LIMIT_MIB.to_string()),
        ]
        .into_iter()
        .chain(COMPOSE_LIGHTHOUSE.map(|(key, value)| {
            let value = match key {
                // Warm restarts: keep the Beacon database across starts.
                "LH_FRESH_START" => "false".into(),
                "LH_DB_BUDGET_MB" => settings.beacon_budget_mib.to_string(),
                "LIGHTHOUSE_EXTRA_FLAGS" => {
                    format!("{value} --disable-upnp --disable-enr-auto-update")
                }
                _ => value.into(),
            };
            (key, value)
        }));
        Ok([
            plist(
                &rpc,
                &rpc_args,
                [],
                &path(&rpc_log)?,
                generation,
                RPC_THROTTLE_SECONDS,
                RPC_EXIT_TIMEOUT_SECONDS,
            ),
            plist(
                &beacon,
                &beacon_args,
                beacon_env,
                &path(&beacon_log)?,
                generation,
                BEACON_THROTTLE_SECONDS,
                BEACON_EXIT_TIMEOUT_SECONDS,
            ),
        ])
    }
}

/// The launchd-only settings an install saves beside the shared record.
struct Settings {
    transaction_relay: bool,
    beacon_budget_mib: u64,
}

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
                        .filter(|&value| value > 0)
                        .ok_or(usage)?,
                );
            }
            _ => return Err(usage.into()),
        }
    }
    Ok((follow, lines))
}

/// Whether a Beacon `/eth/v1/node/version` body names the pinned build. The
/// REST version appends the platform, as in `BUILD/aarch64-macos`.
fn names_build(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body).is_ok_and(|value| {
        value["data"]["version"].as_str().is_some_and(|version| {
            version == LIGHTHOUSE_BUILD
                || version
                    .strip_prefix(LIGHTHOUSE_BUILD)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    })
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

fn plist(
    label: &str,
    args: &[String],
    environment: impl IntoIterator<Item = (&'static str, String)>,
    log: &str,
    generation: Option<&str>,
    throttle: u64,
    timeout: u64,
) -> String {
    let args: String = args
        .iter()
        .map(|value| format!("    <string>{}</string>\n", xml(value)))
        .collect();
    let environment: String = [("PATH", "/usr/bin:/bin:/usr/sbin:/sbin".into())]
        .into_iter()
        .chain(environment)
        .map(|(key, value)| format!("    <key>{key}</key><string>{}</string>\n", xml(&value)))
        .collect();
    let log = xml(log);
    let generation = generation
        .map(|generation| format!("{}{generation}{}\n", GENERATION.0, GENERATION.1))
        .unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
{MARKER}
{generation}<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProgramArguments</key>
  <array>
{args}  </array>
  <key>EnvironmentVariables</key>
  <dict>
{environment}  </dict>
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

/// Stage a whole replacement before stopping the running installation. Hard
/// links preserve the previous files and modes while each rename is atomic.
struct Update {
    stage: PathBuf,
    /// Staged name, destination, and whether a previous file existed.
    files: Vec<(&'static str, PathBuf, bool)>,
    progress: usize,
}

impl Update {
    fn new(root: &Path) -> io::Result<Self> {
        let stage = root.join(format!(".install-{}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&stage)?;
        Ok(Self {
            stage,
            files: Vec::new(),
            progress: 0,
        })
    }

    fn prepare(
        &mut self,
        files: impl IntoIterator<Item = (&'static str, PathBuf)>,
        uid: u32,
    ) -> Result<(), Box<dyn Error>> {
        for (name, path) in files {
            let old = regular_file(&path, uid)?;
            if old {
                fs::hard_link(&path, self.stage.join(format!("{name}.previous")))?;
            }
            self.files.push((name, path, old));
        }
        Ok(())
    }

    /// Whether the update replaces an earlier installation's files.
    fn replaces(&self) -> bool {
        self.files.iter().any(|(_, _, old)| *old)
    }

    fn commit(&mut self) -> io::Result<()> {
        for (name, path, _) in &self.files {
            fs::rename(self.stage.join(name), path)?;
            self.progress += 1;
        }
        Ok(())
    }

    fn restore(&mut self) -> io::Result<()> {
        while self.progress > 0 {
            let (name, path, old) = &self.files[self.progress - 1];
            if *old {
                fs::rename(self.stage.join(format!("{name}.previous")), path)?;
            } else {
                fs::remove_file(path)?;
            }
            self.progress -= 1;
        }
        Ok(())
    }
}

impl Drop for Update {
    fn drop(&mut self) {
        if self.progress == 0 {
            let _ = fs::remove_dir_all(&self.stage);
        } else {
            eprintln!(
                "Install recovery files were kept at {}",
                self.stage.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct Sandbox {
        home: PathBuf,
        instance: Instance,
    }

    impl Sandbox {
        fn new(name: &str) -> Self {
            let home =
                env::temp_dir().join(format!("litepulse-launchd-{name}-{}", std::process::id()));
            DirBuilder::new().mode(0o700).create(&home).unwrap();
            let uid = fs::metadata(&home).unwrap().uid();
            let library = home.join("Library");
            let root = library.join("Application Support/LitePulse-macos-&-test");
            let instance = Instance {
                layout: Layout {
                    scope: Scope::User,
                    executable: root.join("bin/litepulse"),
                    lib: root.join("lib"),
                    data: root.join("data"),
                    units: library.join("LaunchAgents"),
                },
                library,
                root,
                label: format!("{LABEL}-test"),
                domain: format!("gui/{uid}"),
                uid,
                session_only: false,
            };
            Self { home, instance }
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.home).unwrap();
        }
    }

    #[test]
    fn launch_agents_use_loopback_and_the_pinned_beacon_settings() {
        let sandbox = Sandbox::new("plist");
        let [rpc, beacon] = sandbox
            .instance
            .plists(&Record::default(), &settings(false), None)
            .unwrap();
        assert!(rpc.contains("<string>127.0.0.1:8545</string>"));
        assert!(rpc.contains("<string>127.0.0.1:8551</string>"));
        assert!(rpc.contains("<string>http://127.0.0.1:5052</string>"));
        assert!(rpc.contains("<string>--no-transaction-relay</string>"));
        assert!(beacon.contains("<key>LH_HTTP_ADDRESS</key><string>127.0.0.1</string>"));
        assert!(beacon.contains("<string>https://checkpoint.pulsechain.com</string>"));
        assert!(beacon.contains("<key>LH_FRESH_START</key><string>false</string>"));
        assert!(beacon.contains("<key>LH_DB_BUDGET_MB</key><string>2000</string>"));
        assert!(beacon.contains("<key>LH_LOG_LIMIT_MB</key><string>200</string>"));
        assert!(beacon.contains("LitePulse-macos-&amp;-test/logs</string>"));
        assert!(beacon.contains("<key>LH_DISCOVERY_ON_START</key><string>true</string>"));
        assert!(beacon.contains("--disable-upnp --disable-enr-auto-update"));
        assert!(rpc.contains("LitePulse-macos-&amp;-test/data/jwt.hex"));
        assert!(beacon.contains("LitePulse-macos-&amp;-test/data/jwt.hex"));
        for text in [&rpc, &beacon] {
            assert!(text.contains("<key>KeepAlive</key><true/>"));
            assert!(text.contains("<key>Umask</key><integer>63</integer>"));
            if cfg!(target_os = "macos") {
                let path = sandbox.home.join("test.plist");
                fs::write(&path, text).unwrap();
                run(Command::new("/usr/bin/plutil")
                    .args(["-lint", "--"])
                    .arg(path))
                .unwrap();
            }
        }
    }

    #[test]
    fn relay_defaults_off_and_survives_install_options_and_upgrades() {
        let sandbox = Sandbox::new("relay");
        let instance = &sandbox.instance;
        let layout = &instance.layout;
        let args = |flag: Option<&str>| {
            ["--lighthouse", "/tmp/pinned-lighthouse", "--dry-run"]
                .into_iter()
                .chain(flag)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let fresh = instance.plan(&args(None)).unwrap().0;
        assert_eq!(fresh.transaction_relay, Some(false));

        fs::create_dir_all(&layout.data).unwrap();
        fs::write(layout.record(), Record::default().json().to_string()).unwrap();
        let legacy = instance.plan(&args(None)).unwrap().0;
        assert_eq!(legacy.transaction_relay, Some(false));

        let enabled = instance
            .plan(&args(Some(ENABLE_TRANSACTION_RELAY)))
            .unwrap()
            .0;
        assert_eq!(enabled.transaction_relay, Some(true));
        let [rpc, beacon] = instance
            .plists(&enabled.record, &settings(true), None)
            .unwrap();
        assert!(!rpc.contains(DISABLE_TRANSACTION_RELAY));
        assert!(rpc.contains("<string>127.0.0.1:8545</string>"));
        assert!(rpc.contains("<string>127.0.0.1:8551</string>"));
        assert!(beacon.contains("<key>LH_HTTP_ADDRESS</key><string>127.0.0.1</string>"));

        let saved = SavedRecord {
            record: enabled.record,
            transaction_relay: true,
            beacon_budget_mib: DEFAULT_BEACON_BUDGET_MIB,
            generation: None,
        };
        fs::write(layout.record(), saved.json().to_string()).unwrap();
        let upgrade = instance.plan(&args(None)).unwrap().0;
        assert_eq!(upgrade.transaction_relay, Some(true));

        let disabled = instance
            .plan(&args(Some(DISABLE_TRANSACTION_RELAY)))
            .unwrap()
            .0;
        assert_eq!(disabled.transaction_relay, Some(false));
        let [rpc, _] = instance
            .plists(&disabled.record, &settings(false), None)
            .unwrap();
        assert!(rpc.contains(DISABLE_TRANSACTION_RELAY));
        let saved = SavedRecord {
            record: disabled.record,
            transaction_relay: false,
            beacon_budget_mib: DEFAULT_BEACON_BUDGET_MIB,
            generation: None,
        };
        fs::write(layout.record(), saved.json().to_string()).unwrap();
        assert_eq!(
            instance.plan(&args(None)).unwrap().0.transaction_relay,
            Some(false)
        );

        let mut invalid = saved.json();
        invalid["transactionRelay"] = json!("true");
        fs::write(layout.record(), invalid.to_string()).unwrap();
        assert!(instance.plan(&args(None)).is_err());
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
        assert!(super::plan(&instance.layout, &args(&[])).is_err());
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
    fn refuses_unmanaged_or_redirected_install_roots() {
        let sandbox = Sandbox::new("guard");
        let instance = &sandbox.instance;
        let _lock = instance.lock(true).unwrap();
        ensure_directory(instance.root.parent().unwrap(), instance.uid).unwrap();
        assert!(!instance.owned_root().unwrap());
        symlink(&sandbox.home, &instance.root).unwrap();
        assert!(instance.owned_root().is_err());
        fs::remove_file(&instance.root).unwrap();
        ensure_directory(&instance.root, instance.uid).unwrap();
        assert!(instance.owned_root().is_err());
        fs::write(instance.root.join(ROOT_MARKER), &instance.label).unwrap();
        assert!(instance.owned_root().unwrap());
        assert!(!valid_instance("../other"));
        assert!(!valid_instance("-other"));
        assert!(valid_instance("test-1"));
    }

    #[test]
    fn launchd_status_requires_the_expected_plist_and_live_pid() {
        let plist = Path::new("/Users/me/Library/LaunchAgents/test.plist");
        let text = format!(
            "gui/501/test = {{\n\tpath = {}\n\tstate = running\n\tpid = 41\n\truns = 6\n}}",
            plist.display()
        );
        let job = Job::parse(&text, plist).unwrap();
        assert!(job.running);
        assert!(job.description.contains("runs 6"));
        assert!(!job.stopping);
        let stopping =
            Job::parse(&text.replace("state = running", "state = SIGTERMed"), plist).unwrap();
        assert!(stopping.stopping);
        assert!(
            !Job::parse(&text.replace("pid = 41", "pid = 0"), plist)
                .unwrap()
                .running
        );
        assert!(Job::parse(&text, Path::new("/tmp/other.plist")).is_none());
    }

    #[test]
    fn successful_bootout_does_not_mean_the_job_is_gone() {
        let mut reports = ["SIGTERMed", "SIGTERMed"]
            .map(|state| Job {
                running: false,
                stopping: true,
                runs: None,
                program: None,
                arguments: Vec::new(),
                description: state.to_owned(),
            })
            .into_iter();
        let mut pauses = 0;
        wait_for_unload(
            "isolated.beacon",
            || Ok(reports.next()),
            Instant::now() + Duration::from_secs(30),
            || pauses += 1,
        )
        .unwrap();
        assert_eq!(pauses, 2);
    }

    #[test]
    fn stopping_job_timeout_names_the_job_and_its_state() {
        let error = wait_for_unload(
            "isolated.rpc",
            || {
                Ok(Some(Job {
                    running: false,
                    stopping: true,
                    runs: None,
                    program: None,
                    arguments: Vec::new(),
                    description: "SIGTERMed, pid 41".to_owned(),
                }))
            },
            Instant::now(),
            || panic!("expired deadline should end the wait"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("isolated.rpc: SIGTERMed"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_missing_gui_domain_explains_the_desktop_requirement() {
        let mut sandbox = Sandbox::new("missing-gui");
        sandbox.instance.domain = "gui/18446744073709551616".to_owned();
        let error = sandbox.instance.check_domain().unwrap_err().to_string();
        assert!(error.contains("logged-in desktop account"), "{error}");
    }

    #[test]
    fn a_partial_upgrade_puts_the_previous_programs_back() {
        let sandbox = Sandbox::new("upgrade");
        let old = sandbox.home.join("old");
        let added = sandbox.home.join("added");
        let missing_candidate = sandbox.home.join("missing");
        fs::write(&old, "original").unwrap();
        let uid = sandbox.instance.uid;

        let mut update = Update::new(&sandbox.home).unwrap();
        fs::write(update.stage.join("a"), "replacement").unwrap();
        fs::write(update.stage.join("b"), "new file").unwrap();
        update
            .prepare(
                [
                    ("a", old.clone()),
                    ("b", added.clone()),
                    ("c", missing_candidate),
                ],
                uid,
            )
            .unwrap();
        assert!(update.replaces());
        assert!(update.commit().is_err());
        assert_eq!(fs::read_to_string(&old).unwrap(), "replacement");
        assert!(added.exists());
        update.restore().unwrap();
        assert_eq!(fs::read_to_string(&old).unwrap(), "original");
        assert!(!added.exists());
    }

    fn settings(transaction_relay: bool) -> Settings {
        Settings {
            transaction_relay,
            beacon_budget_mib: DEFAULT_BEACON_BUDGET_MIB,
        }
    }

    /// One install generation's content for a staged file name.
    fn content(instance: &Instance, name: &str, relay: bool, generation: &str) -> String {
        let [rpc, beacon] = instance
            .plists(&Record::default(), &settings(relay), Some(generation))
            .unwrap();
        match name {
            "rpc.plist" => rpc,
            "beacon.plist" => beacon,
            "service.json" => SavedRecord {
                record: Record::default(),
                transaction_relay: relay,
                beacon_budget_mib: DEFAULT_BEACON_BUDGET_MIB,
                generation: Some(generation.to_owned()),
            }
            .json()
            .to_string(),
            program => format!("{program} {generation}"),
        }
    }

    #[test]
    fn an_interrupted_install_never_leaves_relay_on_unreported() {
        for (old, new) in [(true, false), (false, true), (true, true), (false, false)] {
            for renamed in 0..=6 {
                let sandbox = Sandbox::new(&format!("interrupt-{old}-{new}-{renamed}"));
                let instance = &sandbox.instance;
                let layout = &instance.layout;
                for dir in [
                    &instance.root.join("bin"),
                    &layout.lib,
                    &layout.data,
                    &layout.units,
                ] {
                    fs::create_dir_all(dir).unwrap();
                }
                fs::write(instance.root.join(ROOT_MARKER), &instance.label).unwrap();
                // The previous complete installation.
                for (name, path) in instance.publication(old) {
                    fs::write(path, content(instance, name, old, "1-1")).unwrap();
                }
                instance.installed(true).unwrap();
                // The process stops after `renamed` renames: no rollback runs.
                let mut update = Update::new(&instance.root).unwrap();
                for (name, _) in instance.publication(new) {
                    fs::write(update.stage.join(name), content(instance, name, new, "2-2"))
                        .unwrap();
                }
                update
                    .prepare(instance.publication(new), instance.uid)
                    .unwrap();
                if let Some((name, _, _)) = update.files.get(renamed) {
                    fs::remove_file(update.stage.join(name)).unwrap();
                }
                assert_eq!(update.commit().is_ok(), renamed == 6);
                assert_eq!(update.progress, renamed);
                update.progress = 0;

                // The next login loads whatever RPC plist is in place.
                let rpc = fs::read_to_string(instance.plist(&instance.labels()[0])).unwrap();
                let relay_runs = !plist_disables_relay(&rpc);
                let case = format!("relay {old} -> {new}, interrupted after {renamed}");
                assert!(
                    !relay_runs || (old && new) || (old && renamed == 0) || (new && renamed == 6),
                    "{case}: relay runs although the requested choice disables it"
                );
                match instance.installed(true) {
                    Ok(saved) => assert_eq!(saved.transaction_relay, relay_runs, "{case}"),
                    Err(error) => {
                        assert_eq!(error.to_string(), INTERRUPTED, "{case}");
                        assert!((1..6).contains(&renamed), "{case}");
                    }
                }
                // Stop and uninstall still accept the mixed installation.
                instance.installed(false).unwrap();
            }
        }
    }

    #[test]
    fn an_installed_program_manages_only_its_own_installation() {
        let sandbox = Sandbox::new("bound");
        let home = sandbox.home.canonicalize().unwrap();
        let uid = sandbox.instance.uid;
        let named = Instance::at(&home, "-named", uid, false);
        let default = Instance::at(&home, "", uid, false);
        for instance in [&named, &default] {
            fs::create_dir_all(instance.root.join("bin")).unwrap();
            fs::write(instance.root.join(ROOT_MARKER), &instance.label).unwrap();
            fs::write(&instance.layout.executable, "program").unwrap();
        }
        let bound = bound_root(&named.layout.executable, uid).unwrap();
        assert_eq!(bound, Some((home.clone(), "-named".to_owned())));
        // A fresh shell's environment selects the default installation; the
        // named installation's program still manages only its own.
        let fresh = Request::parse(Err(env::VarError::NotPresent), None).unwrap();
        let (chosen, suffix) = resolve(fresh, bound.clone(), Some(&home)).unwrap();
        assert_eq!(Instance::at(&chosen, &suffix, uid, false).root, named.root);
        let same = Request::parse(Ok("named".to_owned()), None).unwrap();
        assert_eq!(
            resolve(same, bound.clone(), Some(&home)).unwrap().1,
            "-named"
        );
        // An environment that names another installation is refused.
        let other = Request::parse(Ok("other".to_owned()), None).unwrap();
        assert!(resolve(other, bound.clone(), Some(&home)).is_err());
        let elsewhere = Request::parse(
            Ok("named".to_owned()),
            Some(home.join("Library").into_os_string()),
        )
        .unwrap();
        assert!(resolve(elsewhere, bound, Some(&home)).is_err());
        let default_bound = bound_root(&default.layout.executable, uid).unwrap();
        assert_eq!(default_bound, Some((home.clone(), String::new())));
        let named_request = Request::parse(Ok("named".to_owned()), None).unwrap();
        assert!(resolve(named_request, default_bound, Some(&home)).is_err());
        // A build or the mounted image is not bound to an installation.
        let build = home.join("build/bin/litepulse");
        fs::create_dir_all(build.parent().unwrap()).unwrap();
        fs::write(&build, "program").unwrap();
        assert_eq!(bound_root(&build, uid).unwrap(), None);
        let fresh = Request::parse(Err(env::VarError::NotPresent), None).unwrap();
        assert_eq!(
            resolve(fresh, None, Some(&home)).unwrap(),
            (home.clone(), String::new())
        );
        // A marker that does not match its directory is refused.
        fs::write(named.root.join(ROOT_MARKER), format!("{LABEL}-other")).unwrap();
        assert!(bound_root(&named.layout.executable, uid).is_err());
    }

    #[test]
    fn the_beacon_budget_is_saved_and_stays_below_the_rpc_disk_limit() {
        let compose = COMPOSE_LIGHTHOUSE
            .iter()
            .find(|(key, _)| *key == "LH_DB_BUDGET_MB")
            .unwrap();
        assert_eq!(compose.1, DEFAULT_BEACON_BUDGET_MIB.to_string());
        assert_eq!(BEACON_BUDGET_MAX_MIB, 4557);

        let sandbox = Sandbox::new("budget");
        let instance = &sandbox.instance;
        let args = |extra: &[&str]| {
            ["--lighthouse", "/tmp/pinned-lighthouse", "--dry-run"]
                .into_iter()
                .chain(extra.iter().copied())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            instance.plan(&args(&[])).unwrap().1,
            DEFAULT_BEACON_BUDGET_MIB
        );
        assert_eq!(
            instance
                .plan(&args(&[BEACON_BUDGET_FLAG, "3000"]))
                .unwrap()
                .1,
            3000
        );
        for bad in [
            &[BEACON_BUDGET_FLAG][..],
            &[BEACON_BUDGET_FLAG, "0"],
            &[BEACON_BUDGET_FLAG, "4558"],
        ] {
            assert!(instance.plan(&args(bad)).is_err(), "{bad:?}");
        }
        let [_, beacon] = instance
            .plists(
                &Record::default(),
                &Settings {
                    transaction_relay: false,
                    beacon_budget_mib: 3000,
                },
                None,
            )
            .unwrap();
        assert!(beacon.contains("<key>LH_DB_BUDGET_MB</key><string>3000</string>"));

        fs::create_dir_all(&instance.layout.data).unwrap();
        let mut saved = SavedRecord {
            record: Record::default(),
            transaction_relay: false,
            beacon_budget_mib: 3000,
            generation: None,
        };
        fs::write(instance.layout.record(), saved.json().to_string()).unwrap();
        assert_eq!(instance.plan(&args(&[])).unwrap().1, 3000);
        saved.beacon_budget_mib = 0;
        fs::write(instance.layout.record(), saved.json().to_string()).unwrap();
        assert!(instance.plan(&args(&[])).is_err());
    }

    #[test]
    fn the_unload_wait_covers_each_plists_exit_timeout() {
        let sandbox = Sandbox::new("exit-timeout");
        let instance = &sandbox.instance;
        let plists = instance
            .plists(&Record::default(), &settings(false), None)
            .unwrap();
        for (label, text) in instance.labels().iter().zip(plists) {
            let timeout = instance.exit_timeout(label);
            assert!(text.contains(&format!(
                "<key>ExitTimeOut</key><integer>{timeout}</integer>"
            )));
        }
        assert_eq!(instance.exit_timeout(&instance.labels()[1]), 180);
        assert_eq!(RPC_EXIT_TIMEOUT_SECONDS, 20);
    }

    #[test]
    fn a_loaded_job_without_its_plist_is_recognised_by_its_programs() {
        let sandbox = Sandbox::new("orphan");
        let instance = &sandbox.instance;
        let [rpc, beacon] = instance.labels();
        let print = |label: &str, program: &str, arguments: &[&str]| {
            let arguments: String = arguments.iter().map(|a| format!("\t\t{a}\n")).collect();
            let text = format!(
                "gui/501/{label} = {{\n\tpath = {}\n\tstate = running\n\tprogram = {program}\n\
                 \targuments = {{\n{arguments}\t}}\n\tpid = 41\n\truns = 1\n}}",
                instance.plist(label).display()
            );
            Job::parse(&text, &instance.plist(label)).unwrap()
        };
        let executable = instance.layout.executable.to_str().unwrap();
        let launcher = instance.layout.launcher();
        let launcher = launcher.to_str().unwrap();
        let job = print(&rpc, executable, &[executable, "--network", "pulsechain"]);
        assert_eq!(job.runs, Some(1));
        assert_eq!(job.arguments.len(), 3);
        assert!(instance.runs_our_program(&rpc, &job).unwrap());
        assert!(
            !instance
                .runs_our_program(&rpc, &print(&rpc, "/bin/sh", &["/bin/sh"]))
                .unwrap()
        );
        assert!(
            instance
                .runs_our_program(&beacon, &print(&beacon, "/bin/sh", &["/bin/sh", launcher]))
                .unwrap()
        );
        assert!(
            !instance
                .runs_our_program(
                    &beacon,
                    &print(&beacon, "/bin/sh", &["/bin/sh", "/tmp/x.sh"])
                )
                .unwrap()
        );
    }

    #[test]
    fn only_a_reported_missing_domain_counts_as_no_session() {
        assert_eq!(domain_state(true, ""), Some(true));
        assert_eq!(
            domain_state(
                false,
                "Bad request.\nCould not find domain for port identifier: 0"
            ),
            Some(false)
        );
        assert_eq!(domain_state(false, "Operation not permitted"), None);
    }

    #[test]
    fn lighthouse_is_checked_by_absolute_path() {
        // A bare name would make Command search PATH instead of running the
        // file whose header was read.
        let error = check_lighthouse(Path::new("sh")).unwrap_err().to_string();
        assert!(error.contains("absolute path"), "{error}");
        assert_eq!(
            std::path::absolute("lighthouse").unwrap(),
            env::current_dir().unwrap().join("lighthouse")
        );
    }

    #[test]
    fn the_beacon_answers_as_the_pinned_build() {
        let body = |version: &str| format!(r#"{{"data":{{"version":"{version}"}}}}"#);
        assert!(names_build(
            body("Lighthouse-Pulse/v2.5.1-e671e9d/aarch64-macos").as_bytes()
        ));
        assert!(names_build(body(LIGHTHOUSE_BUILD).as_bytes()));
        assert!(!names_build(
            body("Lighthouse-Pulse/v2.5.1-e671e9dX/aarch64-macos").as_bytes()
        ));
        assert!(!names_build(
            body("Lighthouse/v5.0.0/aarch64-macos").as_bytes()
        ));
        assert!(!names_build(b"not json"));
    }

    #[test]
    fn printed_commands_and_options_are_exact() {
        assert_eq!(
            shell_quote("/Users/a b/Library/Application Support/LitePulse/bin/litepulse"),
            "'/Users/a b/Library/Application Support/LitePulse/bin/litepulse'"
        );
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        let options =
            |args: &[&str]| logs_options(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        assert_eq!(options(&[]).unwrap(), (false, None));
        assert_eq!(options(&["-f", "-n", "500"]).unwrap(), (true, Some(500)));
        for bad in [&["-n"][..], &["-n", "0"], &["-f", "-f"], &["-x"]] {
            assert!(options(bad).is_err(), "{bad:?}");
        }
        assert_eq!(INSTANCE_MAX, 208);
        assert!(valid_instance(&"a".repeat(INSTANCE_MAX)));
        assert!(!valid_instance(&"a".repeat(INSTANCE_MAX + 1)));
        assert!(valid_generation("1765000000000000000-4242"));
        for bad in ["", "1--2", "1-", "1 2", "a"] {
            assert!(!valid_generation(bad), "{bad}");
        }
    }
}
