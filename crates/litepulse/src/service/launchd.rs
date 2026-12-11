//! Per-user macOS LaunchAgents for the loopback LitePulse stack.

use std::{
    fs::{DirBuilder, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
};

use super::*;

const LABEL: &str = "io.github.thedarklightx.litepulse";
const MARKER: &str = "<!-- Written by LitePulse's launchd installer. -->";
const LIGHTHOUSE_BUILD: &str = "Lighthouse-Pulse/v2.5.1-e671e9d";
const NOT_INSTALLED: &str = "LitePulse has no LaunchAgent installation here";
const LAUNCHCTL: &str = "/bin/launchctl";

const HELP: &str = "\
Usage: litepulse service COMMAND

  install [--lighthouse FILE] [--network NAME] [--listen IP:PORT]
          [--engine-port PORT] [--beacon-port PORT] [--p2p-port PORT]
          [--enable-transaction-relay | --no-transaction-relay]
          [--dry-run] [--wait [SECONDS]]
  start | stop | restart
  status [--wait [SECONDS]]
  logs [-f]
  uninstall [--purge]

Install a pair of user LaunchAgents on Apple Silicon. They start at login
and restart while loaded. Stop unloads them for this login session.
A fresh install needs the pinned native lighthouse-pulse binary. The RPC
services bind only to loopback. Transaction relay defaults to disabled.
Use --enable-transaction-relay to permit wallet sends or --no-transaction-relay
to turn relay off. The choice is saved across restarts and upgrades.
Status reports readiness and a verified balance. Uninstall keeps data
unless --purge is supplied. LITEPULSE_MACOS_INSTANCE names an isolated install.
Set LITEPULSE_MACOS_HOME on a named instance to use a temporary home.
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
            let saved = instance.installed()?;
            println!(
                "Configured transaction relay: {}",
                relay_status(saved.transaction_relay)
            );
            instance.status(&saved.record, wait)
        }
        Some("start" | "stop" | "restart") if args.is_empty() => {
            let action = command.unwrap();
            let _lock = instance.lock(false)?;
            instance.installed()?;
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

struct SavedRecord {
    record: Record,
    transaction_relay: bool,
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
        Ok(Some(Self {
            record,
            transaction_relay,
        }))
    }

    fn json(&self) -> Value {
        let mut value = self.record.json();
        value["transactionRelay"] = json!(self.transaction_relay);
        value
    }
}

struct Instance {
    layout: Layout,
    library: PathBuf,
    root: PathBuf,
    label: String,
    domain: String,
    uid: u32,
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
        let instance = env::var("LITEPULSE_MACOS_INSTANCE");
        let suffix = match instance.as_deref() {
            Err(env::VarError::NotPresent) => String::new(),
            Ok(name) if valid_instance(name) => format!("-{name}"),
            _ => return Err("LITEPULSE_MACOS_INSTANCE needs 1–32 lowercase letters, digits or hyphens, starting with a letter or digit".into()),
        };
        let isolated_home = env::var_os("LITEPULSE_MACOS_HOME");
        if isolated_home.is_some() && suffix.is_empty() {
            return Err("LITEPULSE_MACOS_HOME requires a named LITEPULSE_MACOS_INSTANCE".into());
        }
        let user_home = isolated_home
            .or_else(|| env::var_os("HOME"))
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or("The installation home must be an absolute directory")?
            .canonicalize()?;
        if !directory(&user_home, uid)? {
            return Err("The installation home is missing".into());
        }
        let library = user_home.join("Library");
        let root = library
            .join("Application Support")
            .join(format!("LitePulse{suffix}"));
        let layout = Layout {
            scope: Scope::User,
            executable: root.join("bin/litepulse"),
            lib: root.join("lib"),
            data: root.join("data"),
            units: library.join("LaunchAgents"),
        };
        Ok(Self {
            layout,
            library,
            root,
            label: format!("{LABEL}{suffix}"),
            domain: format!("gui/{uid}"),
            uid,
        })
    }

    fn labels(&self) -> [String; 2] {
        [
            format!("{}.rpc", self.label),
            format!("{}.beacon", self.label),
        ]
    }

    fn plist(&self, label: &str) -> PathBuf {
        self.layout.units.join(format!("{label}.plist"))
    }

    fn log_paths(&self) -> [PathBuf; 2] {
        [
            self.root.join("logs/litepulse.log"),
            self.root.join("logs/lighthouse.log"),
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
        let marker = self.root.join(".litepulse-launchd");
        if !regular_file(&marker, self.uid)? || fs::read_to_string(marker)? != self.label {
            return Err(format!(
                "{} is not a LitePulse-managed directory",
                self.root.display()
            )
            .into());
        }
        Ok(true)
    }

    fn owned_plist(&self, label: &str) -> Result<bool, Box<dyn Error>> {
        if !directory(&self.layout.units, self.uid)? {
            return Ok(false);
        }
        let path = self.plist(label);
        if !regular_file(&path, self.uid)? {
            return Ok(false);
        }
        if !fs::read_to_string(&path)?
            .lines()
            .any(|line| line == MARKER)
        {
            return Err(
                format!("{} is not a LitePulse-managed LaunchAgent", path.display()).into(),
            );
        }
        Ok(true)
    }

    fn check_record_path(&self) -> Result<(), Box<dyn Error>> {
        if directory(&self.layout.data, self.uid)? {
            regular_file(&self.layout.record(), self.uid)?;
        }
        Ok(())
    }

    fn installed(&self) -> Result<SavedRecord, Box<dyn Error>> {
        if !self.owned_root()? {
            return Err(NOT_INSTALLED.into());
        }
        for label in self.labels() {
            if !self.owned_plist(&label)? {
                return Err(NOT_INSTALLED.into());
            }
        }
        self.check_record_path()?;
        let saved = SavedRecord::read(&self.layout)?.ok_or(NOT_INSTALLED)?;
        saved.record.validate(false)?;
        Ok(saved)
    }

    fn check_domain(&self) -> Result<(), Box<dyn Error>> {
        let output = Command::new(LAUNCHCTL)
            .args(["print", &self.domain])
            .output()?;
        if !output.status.success() {
            return Err(format!(
                "LaunchAgent domain {} unavailable; run from the logged-in desktop account ({})",
                self.domain,
                String::from_utf8_lossy(&output.stderr).trim()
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
        if self.job(label)?.is_some() {
            if !self.owned_plist(label)? {
                return Err(format!("refusing to unload {label} without its managed plist").into());
            }
            run(Command::new(LAUNCHCTL).args(["bootout", &format!("{}/{label}", self.domain)]))?;
            // bootout can return while launchd still lists a terminating job.
            // Wait for removal before a restart or install reuses the label.
            self.wait_for_removal(label)?;
        }
        Ok(())
    }

    fn wait_for_removal(&self, label: &str) -> Result<(), Box<dyn Error>> {
        wait_for_unload(
            label,
            || self.job(label),
            Instant::now() + Duration::from_secs(30),
            || thread::sleep(Duration::from_millis(100)),
        )
    }

    fn stop(&self) -> Result<(), Box<dyn Error>> {
        for label in self.labels().iter().rev() {
            self.unload(label)?;
        }
        Ok(())
    }

    fn plan(&self, args: &[String]) -> Result<Plan, Box<dyn Error>> {
        self.check_record_path()?;
        let (record, transaction_relay) = match SavedRecord::read(&self.layout)? {
            Some(saved) => (Some(saved.record), saved.transaction_relay),
            None => (None, false),
        };
        plan_with_record(&self.layout, args, record, Some(transaction_relay))
    }

    fn install(&self, args: &[String]) -> Result<i32, Box<dyn Error>> {
        let layout = &self.layout;
        // Preview is read-only and works without a launchd GUI session.
        if args.iter().any(|arg| arg == "--dry-run") {
            self.owned_root()?;
            let plan = self.plan(args)?;
            let plists = self.plists(&plan.record, plan.transaction_relay.unwrap_or(false))?;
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
        let plan = self.plan(args)?;
        let transaction_relay = plan.transaction_relay.unwrap_or(false);
        let plists = self.plists(&plan.record, transaction_relay)?;
        self.check_domain()?;
        run(Command::new("/usr/bin/perl").args(["-MIO::Socket::INET", "-e", "1"]))?;
        let executable = env::current_exe()?;
        for source in [&executable, &plan.lighthouse] {
            validate_arm64(source)?;
        }
        let version = Command::new(&plan.lighthouse)
            .arg("--version")
            .output()
            .map_err(|error| {
                format!(
                    "Cannot run Lighthouse-Pulse {}: {error}",
                    plan.lighthouse.display()
                )
            })?;
        if !version.status.success()
            || !String::from_utf8_lossy(&version.stdout)
                .split_ascii_whitespace()
                .any(|word| word == LIGHTHOUSE_BUILD)
        {
            return Err(format!("Lighthouse-Pulse {LIGHTHOUSE_BUILD} is required").into());
        }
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
            let marker = self.root.join(".litepulse-launchd");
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
            self.root.join("logs"),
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
        let stage = &update.stage;
        place(&executable, &stage.join("0"))?;
        place(&plan.lighthouse, &stage.join("1"))?;
        write(&stage.join("2"), LAUNCHER.as_bytes(), 0o600)?;
        let saved = SavedRecord {
            record: plan.record,
            transaction_relay,
        };
        write(
            &stage.join("3"),
            format!("{:#}\n", saved.json()).as_bytes(),
            0o600,
        )?;
        for (i, plist) in plists.iter().enumerate() {
            let path = stage.join((4 + i).to_string());
            write(&path, plist.as_bytes(), 0o600)?;
            run(Command::new("/usr/bin/plutil")
                .args(["-lint", "--"])
                .arg(path))?;
        }
        update.prepare(
            [
                layout.executable.clone(),
                layout.lighthouse(),
                layout.launcher(),
                layout.record(),
                self.plist(&labels[0]),
                self.plist(&labels[1]),
            ],
            self.uid,
        )?;

        let result = (|| {
            self.stop()?;
            check_ports(&saved.record)?;
            update.commit()?;
            self.start()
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
        println!("Loaded both LitePulse LaunchAgents. They start at user login.");
        println!(
            "RPC endpoint: http://{}\nTransaction relay: {}\nCheck: {} service status",
            saved.record.listen,
            relay_status(transaction_relay),
            layout.executable.display()
        );
        if let Some(wait) = plan.wait {
            self.status(&saved.record, Some(wait))
        } else {
            Ok(0)
        }
    }

    fn status(&self, record: &Record, wait: Option<WaitLimit>) -> Result<i32, Box<dyn Error>> {
        self.check_domain()?;
        poll_status_with(record, wait, || {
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
        self.installed()?;
        if !(args.is_empty() || args == ["-f"]) {
            return Err("Use litepulse service logs with optional -f".into());
        }
        let mut tail = Command::new("/usr/bin/tail");
        tail.args(["-n", "100"]);
        if args == ["-f"] {
            tail.arg("-F");
        }
        directory(&self.root.join("logs"), self.uid)?;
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
        self.check_domain()?;
        for label in self.labels() {
            self.owned_plist(&label)?;
            self.job(&label)?;
        }
        self.stop()?;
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
        transaction_relay: bool,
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
        if !transaction_relay {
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
        ]
        .into_iter()
        .chain(COMPOSE_LIGHTHOUSE.map(|(key, value)| {
            let value = match key {
                "LH_FRESH_START" => "false".into(),
                "LH_DB_BUDGET_MB" => "0".into(),
                "LIGHTHOUSE_EXTRA_FLAGS" => {
                    format!("{value} --disable-upnp --disable-enr-auto-update")
                }
                _ => value.into(),
            };
            (key, value)
        }));
        Ok([
            plist(&rpc, &rpc_args, [], &path(&rpc_log)?, 35, 20),
            plist(
                &beacon,
                &beacon_args,
                beacon_env,
                &path(&beacon_log)?,
                10,
                180,
            ),
        ])
    }
}

fn valid_instance(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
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
    throttle: u32,
    timeout: u32,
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
        let state = get("state").unwrap_or("unknown");
        let pid = get("pid").unwrap_or("-");
        let runs = get("runs").unwrap_or("-");
        let last = get("last exit code")
            .or_else(|| get("last terminating signal"))
            .unwrap_or("-");
        Some(Self {
            running: state == "running" && pid.parse::<u32>().is_ok_and(|pid| pid > 0),
            stopping: state == "SIGTERMed",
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
            return Err(format!("launchd did not unload {label}: {}", job.description).into());
        }
        pause();
    }
    Ok(())
}

/// Stage a whole replacement before stopping the running installation. Hard
/// links preserve the previous files and modes while each rename is atomic.
struct Update {
    stage: PathBuf,
    files: Vec<(PathBuf, bool)>,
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
        files: impl IntoIterator<Item = PathBuf>,
        uid: u32,
    ) -> Result<(), Box<dyn Error>> {
        for (i, path) in files.into_iter().enumerate() {
            let old = regular_file(&path, uid)?;
            if old {
                fs::hard_link(&path, self.stage.join(format!("{i}.previous")))?;
            }
            self.files.push((path, old));
        }
        Ok(())
    }

    fn commit(&mut self) -> io::Result<()> {
        for (i, (path, _)) in self.files.iter().enumerate() {
            fs::rename(self.stage.join(i.to_string()), path)?;
            self.progress += 1;
        }
        Ok(())
    }

    fn restore(&mut self) -> io::Result<()> {
        while self.progress > 0 {
            let i = self.progress - 1;
            let (path, old) = &self.files[i];
            if *old {
                fs::rename(self.stage.join(format!("{i}.previous")), path)?;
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
        let [rpc, beacon] = sandbox.instance.plists(&Record::default(), false).unwrap();
        assert!(rpc.contains("<string>127.0.0.1:8545</string>"));
        assert!(rpc.contains("<string>127.0.0.1:8551</string>"));
        assert!(rpc.contains("<string>http://127.0.0.1:5052</string>"));
        assert!(rpc.contains("<string>--no-transaction-relay</string>"));
        assert!(beacon.contains("<key>LH_HTTP_ADDRESS</key><string>127.0.0.1</string>"));
        assert!(beacon.contains("<string>https://checkpoint.pulsechain.com</string>"));
        assert!(beacon.contains("<key>LH_FRESH_START</key><string>false</string>"));
        assert!(beacon.contains("<key>LH_DB_BUDGET_MB</key><string>0</string>"));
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
        let fresh = instance.plan(&args(None)).unwrap();
        assert_eq!(fresh.transaction_relay, Some(false));

        fs::create_dir_all(&layout.data).unwrap();
        fs::write(layout.record(), Record::default().json().to_string()).unwrap();
        let legacy = instance.plan(&args(None)).unwrap();
        assert_eq!(legacy.transaction_relay, Some(false));

        let enabled = instance
            .plan(&args(Some(ENABLE_TRANSACTION_RELAY)))
            .unwrap();
        assert_eq!(enabled.transaction_relay, Some(true));
        let [rpc, beacon] = instance.plists(&enabled.record, true).unwrap();
        assert!(!rpc.contains(DISABLE_TRANSACTION_RELAY));
        assert!(rpc.contains("<string>127.0.0.1:8545</string>"));
        assert!(rpc.contains("<string>127.0.0.1:8551</string>"));
        assert!(beacon.contains("<key>LH_HTTP_ADDRESS</key><string>127.0.0.1</string>"));

        let saved = SavedRecord {
            record: enabled.record,
            transaction_relay: true,
        };
        fs::write(layout.record(), saved.json().to_string()).unwrap();
        let upgrade = instance.plan(&args(None)).unwrap();
        assert_eq!(upgrade.transaction_relay, Some(true));

        let disabled = instance
            .plan(&args(Some(DISABLE_TRANSACTION_RELAY)))
            .unwrap();
        assert_eq!(disabled.transaction_relay, Some(false));
        let [rpc, _] = instance.plists(&disabled.record, false).unwrap();
        assert!(rpc.contains(DISABLE_TRANSACTION_RELAY));
        let saved = SavedRecord {
            record: disabled.record,
            transaction_relay: false,
        };
        fs::write(layout.record(), saved.json().to_string()).unwrap();
        assert_eq!(
            instance.plan(&args(None)).unwrap().transaction_relay,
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
        fs::write(instance.root.join(".litepulse-launchd"), &instance.label).unwrap();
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
        fs::write(update.stage.join("0"), "replacement").unwrap();
        fs::write(update.stage.join("1"), "new file").unwrap();
        update
            .prepare([old.clone(), added.clone(), missing_candidate], uid)
            .unwrap();
        assert!(update.commit().is_err());
        assert_eq!(fs::read_to_string(&old).unwrap(), "replacement");
        assert!(added.exists());
        update.restore().unwrap();
        assert_eq!(fs::read_to_string(&old).unwrap(), "original");
        assert!(!added.exists());
    }
}
