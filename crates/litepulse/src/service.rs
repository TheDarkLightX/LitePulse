//! `litepulse service`: run LitePulse and a local lighthouse-pulse consensus
//! client as two background services. macOS uses the per-user launchd backend.
//!
//! On Linux, root commands manage systemd system units that start at boot and run as
//! the `litepulse` account. Run as another user, they manage that user's units,
//! which start at login, or at boot once lingering is enabled.

use std::{
    collections::BTreeMap,
    env,
    error::Error,
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

use litepulse::{
    RPC_DEADLINE,
    head::{BEACON_DEADLINE, Beacon},
    jwt::JwtSecret,
    limits::BEACON_BYTES,
    status::STATUS_POLL_INTERVAL,
};
use litepulse_verify::network::Network;
use serde_json::{Value, json};

use crate::{settings, startup};

mod launchd;

const LITEPULSE_UNIT: &str = "litepulse.service";
const LIGHTHOUSE_UNIT: &str = "litepulse-lighthouse.service";
const UNITS: [&str; 2] = [LITEPULSE_UNIT, LIGHTHOUSE_UNIT];

/// The first line of each unit file the install writes. Uninstall removes
/// only files that carry it, and install never replaces a unit without it.
const MARKER: &str =
    "# Written by `litepulse service install`; `litepulse service uninstall` removes it.";

/// The Compose stack's lighthouse launcher. It bounds the database by
/// re-checkpointing and restarts lighthouse on the peers it last held.
const LAUNCHER: &str = include_str!("../../../deploy/consensus/lighthouse-run.sh");

/// lighthouse-pulse's `--version` output contains this; upstream Lighthouse
/// does not know the PulseChain networks.
const LIGHTHOUSE_PULSE: &str = "Lighthouse-Pulse/";

/// The Engine API's default port (execution-apis, src/engine/authentication.md).
const ENGINE_PORT: u16 = 8551;
/// lighthouse's default REST port (`lighthouse bn --help`: "localhost:5052").
const BEACON_PORT: u16 = 5052;
/// lighthouse's default TCP and discovery UDP port; QUIC takes the next port
/// (Lighthouse book, "Advanced networking"; `lighthouse bn --help`, `--port`).
const P2P_PORT: u16 = 9000;

/// The lighthouse settings of the Compose stack (deploy/docker-compose.yml,
/// service `lighthouse`), so the local consensus client runs as it does there:
/// every start begins from a fresh checkpoint sync, the database is
/// re-checkpointed when it outgrows 2,000 MB (checked every 300 seconds), it
/// keeps 50 target peers, and it skips the deposit contract, which only
/// validators need.
const LIGHTHOUSE_TARGET_PEERS: &str = "50";
const LIGHTHOUSE_NO_DEPOSITS: &str = "--disable-deposit-contract-sync";
const COMPOSE_LIGHTHOUSE: [(&str, &str); 5] = [
    ("LH_FRESH_START", "true"),
    ("LH_DB_BUDGET_MB", "2000"),
    ("LH_CHECK_SECONDS", "300"),
    ("CL_TARGET_PEERS", LIGHTHOUSE_TARGET_PEERS),
    ("LIGHTHOUSE_EXTRA_FLAGS", LIGHTHOUSE_NO_DEPOSITS),
];
/// The Compose stack's `stop_grace_period` for lighthouse.
const LIGHTHOUSE_STOP: &str = "3min";

/// The account the system units run as.
const ACCOUNT: &str = "litepulse";
/// The address whose balance `status` reads, as the quickstart's check does.
const PROBE_ADDRESS: &str = "0x0000000000000000000000000000000000000000";
const INVALID_RECORD: &str = "service.json is invalid. Restore a valid install record from backup.";
const ENABLE_TRANSACTION_RELAY: &str = "--enable-transaction-relay";
const DISABLE_TRANSACTION_RELAY: &str = "--no-transaction-relay";
// Match the RPC HTTP reader's I/O chunk (serve.rs, HTTP_READ_BUFFER_BYTES).
const SERVICE_IO_BUFFER: usize = 4096;

const USAGE: &str = "\
Usage: litepulse service COMMAND
       litepulse service --help | -h

Commands:
  install [--lighthouse FILE] [--network NAME] [--listen IP:PORT]
          [--engine-port PORT] [--beacon-port PORT] [--p2p-port PORT] [--dry-run]
          [--wait [SECONDS]]
      Install LitePulse and lighthouse-pulse as two services that start at boot
      (root) or at login (other users), restart on failure, and start now.
      A fresh install needs --lighthouse. An upgrade keeps the data and uses
      the installed lighthouse when --lighthouse is omitted. Use a loopback
      --listen and distinct nonzero TCP ports. Leave the UDP port after
      --p2p-port free for QUIC. The recorded network stays fixed.
      --wait uses the same verified balance check as status --wait.
      --dry-run validates the plan and prints both unit files without
      binding ports, writing files or changing the running services.
  start | stop
      Start or stop both services.
  status [--wait [SECONDS]]
      Show both services, lighthouse's sync, LitePulse's readiness and a
      verified balance read. Exits 0 only when both services run, LitePulse is
      ready and the balance read names its verified block. --wait polls until
      then, until a service fails, or until the polling budget expires.
      Set SECONDS to a whole number. Ctrl-C ends the wait.
  logs [JOURNALCTL OPTIONS]
      Show both services' logs, for example `logs -f` to follow them.
  uninstall [--purge]
      Stop and remove both services and their programs. The data directory
      stays, with the choices the install recorded; a later install uses them.
      --purge also deletes the data directory and, for root, the litepulse
      account if the install created it.
";

pub(super) fn main(mut args: impl Iterator<Item = OsString>) -> Result<i32, Box<dyn Error>> {
    let command = args.next();
    let rest: Vec<String> = args
        .map(|arg| arg.into_string().map_err(|_| "arguments must be UTF-8"))
        .collect::<Result<_, _>>()?;
    let command = command.as_ref().and_then(|command| command.to_str());
    if cfg!(target_os = "macos") {
        return launchd::dispatch(command, &rest);
    }
    match command {
        Some("install") => install(&rest),
        Some("start") => change("start", &rest),
        Some("stop") => change("stop", &rest),
        Some("status") => status(&rest),
        Some("logs") => logs(&rest),
        Some("uninstall") => uninstall(&rest),
        Some("--help" | "-h") => {
            print!("{USAGE}");
            Ok(0)
        }
        _ => Err(USAGE.into()),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scope {
    System,
    User,
}

/// Where the install puts each file.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Layout {
    scope: Scope,
    /// The installed `litepulse` program.
    executable: PathBuf,
    /// The lighthouse program and its launcher.
    lib: PathBuf,
    /// The JWT secret, both data directories and the install record.
    data: PathBuf,
    /// The unit files.
    units: PathBuf,
}

impl Layout {
    fn system() -> Self {
        Self {
            scope: Scope::System,
            executable: "/usr/local/bin/litepulse".into(),
            lib: "/usr/local/lib/litepulse".into(),
            data: "/var/lib/litepulse".into(),
            units: "/etc/systemd/system".into(),
        }
    }

    /// The XDG base directories: `$XDG_DATA_HOME` and `$XDG_CONFIG_HOME` when
    /// they are absolute, and otherwise `~/.local/share` and `~/.config`. The
    /// lighthouse program goes to `~/.local/lib/litepulse`, the per-user
    /// counterpart of `/usr/local/lib` in file-hierarchy(7), and never into the
    /// data directory, whose `lighthouse` is lighthouse's database.
    fn user(home: &Path, data_home: Option<OsString>, config_home: Option<OsString>) -> Self {
        let base = |value: Option<OsString>, default: &str| {
            value
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .unwrap_or_else(|| home.join(default))
        };
        Self {
            scope: Scope::User,
            executable: home.join(".local/bin/litepulse"),
            lib: home.join(".local/lib/litepulse"),
            data: base(data_home, ".local/share").join("litepulse"),
            units: base(config_home, ".config").join("systemd/user"),
        }
    }

    fn current() -> Result<Self, Box<dyn Error>> {
        if effective_uid()? == 0 {
            return Ok(Self::system());
        }
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|home| home.is_absolute())
            .ok_or("HOME must name an absolute directory")?;
        Ok(Self::user(
            &home,
            env::var_os("XDG_DATA_HOME"),
            env::var_os("XDG_CONFIG_HOME"),
        ))
    }

    fn lighthouse(&self) -> PathBuf {
        self.lib.join("lighthouse")
    }

    fn launcher(&self) -> PathBuf {
        self.lib.join("lighthouse-run.sh")
    }

    fn secret(&self) -> PathBuf {
        self.data.join("jwt.hex")
    }

    fn record(&self) -> PathBuf {
        self.data.join("service.json")
    }

    fn unit(&self, name: &str) -> PathBuf {
        self.units.join(name)
    }

    fn systemctl(&self) -> Command {
        let mut command = Command::new("systemctl");
        self.user_manager(&mut command);
        command
    }

    fn journalctl(&self) -> Command {
        let mut command = Command::new("journalctl");
        self.user_manager(&mut command);
        command
    }

    /// Points a command at the user's service manager. A shell from `su` or
    /// `sudo -u` often lacks `XDG_RUNTIME_DIR`, where the manager listens.
    fn user_manager(&self, command: &mut Command) {
        if self.scope == Scope::System {
            return;
        }
        command.arg("--user");
        if env::var_os("XDG_RUNTIME_DIR").is_none()
            && let Ok(uid) = effective_uid()
        {
            let runtime = PathBuf::from(format!("/run/user/{uid}"));
            if runtime.is_dir() {
                command.env("XDG_RUNTIME_DIR", runtime);
            }
        }
    }
}

/// The effective user ID, from the third field of `Uid:` in /proc/self/status
/// (proc(5)).
fn effective_uid() -> io::Result<u32> {
    fs::read_to_string("/proc/self/status")?
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().nth(1))
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| io::Error::other("no effective user ID in /proc/self/status"))
}

/// The choices an install records, so that later commands and upgrades use them.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Record {
    network: Network,
    listen: SocketAddr,
    engine_port: u16,
    beacon_port: u16,
    p2p_port: u16,
    /// Whether this install created the `litepulse` account.
    created_account: bool,
}

impl Default for Record {
    fn default() -> Self {
        Self {
            network: Network::DEFAULT,
            listen: settings::LISTEN,
            engine_port: ENGINE_PORT,
            beacon_port: BEACON_PORT,
            p2p_port: P2P_PORT,
            created_account: false,
        }
    }
}

impl Record {
    fn json(&self) -> Value {
        json!({
            "network": self.network.params().name,
            "listen": self.listen.to_string(),
            "enginePort": self.engine_port,
            "beaconPort": self.beacon_port,
            "p2pPort": self.p2p_port,
            "createdAccount": self.created_account,
        })
    }

    fn parse(value: &Value) -> Option<Self> {
        let port = |name: &str| u16::try_from(value[name].as_u64()?).ok();
        Some(Self {
            network: Network::from_name(value["network"].as_str()?)?,
            listen: value["listen"].as_str()?.parse().ok()?,
            engine_port: port("enginePort")?,
            beacon_port: port("beaconPort")?,
            p2p_port: port("p2pPort")?,
            created_account: value["createdAccount"].as_bool()?,
        })
    }

    fn read_json(layout: &Layout) -> Result<Option<Value>, Box<dyn Error>> {
        let text = match fs::read_to_string(layout.record()) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(Some(
            serde_json::from_str(&text).map_err(|_| INVALID_RECORD)?,
        ))
    }

    fn read(layout: &Layout) -> Result<Option<Self>, Box<dyn Error>> {
        Self::read_json(layout)?
            .map(|value| Self::parse(&value).ok_or_else(|| INVALID_RECORD.into()))
            .transpose()
    }

    fn validate(&self, changing_network: bool) -> Result<(), startup::Problem> {
        startup::Install {
            rpc: self.listen,
            engine: self.engine_port,
            beacon: self.beacon_port,
            p2p: self.p2p_port,
            changing_network,
        }
        .validate()
    }

    /// lighthouse's network name and checkpoint server: the Compose stack's for
    /// mainnet, and the published testnet instructions' for testnet v4.
    fn consensus(&self) -> (&'static str, &'static str) {
        match self.network {
            Network::PulseChain => ("pulsechain", "https://checkpoint.pulsechain.com"),
            Network::PulseChainTestnetV4 => (
                "pulsechain_testnet_v4",
                "https://checkpoint.v4.testnet.pulsechain.com",
            ),
        }
    }

    fn beacon_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.beacon_port)
    }
}

/// A path as one quoted unit-file word. Characters that unit files treat
/// specially (`%`, `$`, `\`, `"`), list separators and control characters are
/// refused rather than escaped.
fn word(path: &Path) -> Result<String, Box<dyn Error>> {
    let text = path
        .to_str()
        .filter(|text| {
            !text
                .chars()
                .any(|c| c.is_control() || matches!(c, '%' | '$' | '\\' | '"' | ','))
        })
        .ok_or_else(|| {
            format!(
                "{} contains a character that unit files treat specially",
                path.display()
            )
        })?;
    Ok(format!("\"{text}\""))
}

fn unit_head(layout: &Layout, description: &str, documentation: &str) -> String {
    let mut text =
        format!("{MARKER}\n[Unit]\nDescription={description}\nDocumentation={documentation}\n");
    // A user's service manager has no network targets.
    if layout.scope == Scope::System {
        text.push_str("Wants=network-online.target\nAfter=network-online.target\n");
    }
    text.push_str("\n[Service]\nType=exec\n");
    if layout.scope == Scope::System {
        text.push_str(&format!("User={ACCOUNT}\nGroup={ACCOUNT}\n"));
    }
    text
}

/// Sandboxing for the system units: what deploy/litepulse.service's
/// `DynamicUser=` implies (`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
/// `RemoveIPC`, `RestrictSUIDSGID`), and kernel, device and namespace
/// protections that neither program needs to lack. Only the data directory
/// stays writable (`ReadWritePaths=`, added per install). A user's service
/// manager needs user namespaces for most of these, which Ubuntu restricts, so
/// user units keep `NoNewPrivileges=` only.
const SYSTEM_SANDBOX: &str = "\
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RemoveIPC=yes
RestrictSUIDSGID=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
# Netlink stays allowed: libp2p may list the network interfaces through it.
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
";

fn unit_tail(layout: &Layout) -> Result<String, Box<dyn Error>> {
    Ok(match layout.scope {
        Scope::System => format!(
            "NoNewPrivileges=yes\n{SYSTEM_SANDBOX}ReadWritePaths={}\n\n[Install]\nWantedBy=multi-user.target\n",
            word(&layout.data)?
        ),
        Scope::User => "NoNewPrivileges=yes\n\n[Install]\nWantedBy=default.target\n".to_owned(),
    })
}

fn litepulse_unit(layout: &Layout, record: &Record) -> Result<String, Box<dyn Error>> {
    let mut text = unit_head(
        layout,
        "LitePulse proof-verifying PulseChain JSON-RPC",
        "https://github.com/TheDarkLightX/LitePulse",
    );
    text.push_str(&format!(
        "ExecStart={} --network {} --listen {} --beacon {} --datadir {} --disk.watch {} \
         --authrpc.listen 127.0.0.1:{} --authrpc.jwtsecret {}\n",
        word(&layout.executable)?,
        record.network.params().name,
        record.listen,
        record.beacon_url(),
        word(&layout.data.join("litepulse"))?,
        word(&layout.data.join("lighthouse"))?,
        record.engine_port,
        word(&layout.secret())?,
    ));
    // The same restart and stop windows as deploy/litepulse.service.
    text.push_str(
        "Restart=on-failure\n\
         # Match the incumbent's dial history window between process starts.\n\
         RestartSec=35s\nKillSignal=SIGTERM\n\
         # Two application shutdown windows, one to drain and one to reap.\n\
         TimeoutStopSec=20s\n",
    );
    text.push_str(&unit_tail(layout)?);
    Ok(text)
}

fn lighthouse_unit(layout: &Layout, record: &Record) -> Result<String, Box<dyn Error>> {
    let mut text = unit_head(
        layout,
        "lighthouse-pulse consensus client for LitePulse",
        "https://gitlab.com/pulsechaincom/lighthouse-pulse",
    );
    let (network, checkpoint) = record.consensus();
    let quoted = |path: PathBuf| word(&path).map(|word| word.trim_matches('"').to_owned());
    let settings = [
        ("LH_BINARY", quoted(layout.lighthouse())?),
        ("LH_DATADIR", quoted(layout.data.join("lighthouse"))?),
        ("LH_NETWORK", network.to_owned()),
        ("LH_CHECKPOINT_URL", checkpoint.to_owned()),
        (
            "LH_EXECUTION_ENDPOINT",
            format!("http://127.0.0.1:{}", record.engine_port),
        ),
        ("LH_JWT", quoted(layout.secret())?),
        ("LH_HTTP_ADDRESS", "127.0.0.1".to_owned()),
        ("LH_HTTP_PORT", record.beacon_port.to_string()),
        ("LH_P2P_PORT", record.p2p_port.to_string()),
    ];
    for (name, value) in settings
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .chain(COMPOSE_LIGHTHOUSE)
    {
        text.push_str(&format!("Environment=\"{name}={value}\"\n"));
    }
    text.push_str(&format!(
        "ExecStart=/bin/sh {}\n\
         # The launcher restarts lighthouse itself; systemd restarts the launcher.\n\
         Restart=on-failure\n\
         # The Compose stack's stop_grace_period for lighthouse.\n\
         TimeoutStopSec={LIGHTHOUSE_STOP}\n",
        word(&layout.launcher())?,
    ));
    text.push_str(&unit_tail(layout)?);
    Ok(text)
}

struct InstallOptions {
    lighthouse: Option<PathBuf>,
    record: Record,
    dry_run: bool,
    wait: Option<WaitLimit>,
    /// Only launchd supports configuring relay through the service installer.
    transaction_relay: Option<bool>,
}

/// What an install does: the lighthouse program it installs and the choices
/// it records.
struct Plan {
    lighthouse: PathBuf,
    record: Record,
    dry_run: bool,
    wait: Option<WaitLimit>,
    /// Whether an earlier install left its record: an upgrade, or an install
    /// after `uninstall`, which keeps the record.
    upgrade: bool,
    transaction_relay: Option<bool>,
}

/// Reads the choices an earlier install recorded and applies `args` to them.
/// An upgrade without `--lighthouse` keeps the installed program; after
/// `uninstall` the program is gone, so `--lighthouse` is needed again.
fn plan(layout: &Layout, args: &[String]) -> Result<Plan, Box<dyn Error>> {
    plan_with_record(layout, args, Record::read(layout)?, None)
}

fn plan_with_record(
    layout: &Layout,
    args: &[String],
    previous: Option<Record>,
    transaction_relay: Option<bool>,
) -> Result<Plan, Box<dyn Error>> {
    let upgrade = previous.is_some();
    let options = install_options(args, previous, transaction_relay)?;
    let lighthouse = match options.lighthouse {
        Some(path) => path,
        None if upgrade && layout.lighthouse().is_file() => layout.lighthouse(),
        None => {
            return Err(
                "--lighthouse FILE is required: the lighthouse-pulse program to run".into(),
            );
        }
    };
    Ok(Plan {
        lighthouse,
        record: options.record,
        dry_run: options.dry_run,
        wait: options.wait,
        upgrade,
        transaction_relay: options.transaction_relay,
    })
}

fn install_options(
    args: &[String],
    previous: Option<Record>,
    transaction_relay: Option<bool>,
) -> Result<InstallOptions, Box<dyn Error>> {
    let saved_network = previous.as_ref().map(|record| record.network);
    let mut options = InstallOptions {
        lighthouse: None,
        record: previous.unwrap_or_default(),
        dry_run: false,
        wait: None,
        transaction_relay,
    };
    let mut relay_flag = None;
    let mut args = args.iter().peekable();
    while let Some(name) = args.next() {
        match name.as_str() {
            ENABLE_TRANSACTION_RELAY | DISABLE_TRANSACTION_RELAY if transaction_relay.is_some() => {
                let enabled = name == ENABLE_TRANSACTION_RELAY;
                if relay_flag.is_some_and(|previous| previous != enabled) {
                    return Err(
                        "Use only one of --enable-transaction-relay and --no-transaction-relay."
                            .into(),
                    );
                }
                relay_flag = Some(enabled);
                options.transaction_relay = Some(enabled);
                continue;
            }
            "--dry-run" => {
                options.dry_run = true;
                continue;
            }
            "--wait" => {
                let seconds = args.next_if(|value| !value.starts_with("--"));
                options.wait = Some(WaitLimit::parse(seconds.map(String::as_str))?);
                continue;
            }
            "--lighthouse" | "--network" | "--listen" | "--engine-port" | "--beacon-port"
            | "--p2p-port" => (),
            _ => {
                return Err(format!(
                    "{name} is not an install option. Run litepulse service --help."
                )
                .into());
            }
        }
        let value = args
            .next()
            .filter(|value| !value.is_empty() && !value.starts_with("--"))
            .ok_or_else(|| format!("{name} needs a value. Run litepulse service --help."))?;
        match name.as_str() {
            "--lighthouse" => options.lighthouse = Some(value.into()),
            "--network" => {
                options.record.network = Network::from_name(value)
                    .ok_or("--network is unknown. Use pulsechain or pulsechain-testnet-v4.")?;
            }
            "--listen" => options.record.listen = value.parse().map_err(|_| {
                "--listen needs a numeric IP and port. Use a loopback IP and an unused wallet RPC port."
            })?,
            "--engine-port" => options.record.engine_port = crate::parse_flag(name, value)?,
            "--beacon-port" => options.record.beacon_port = crate::parse_flag(name, value)?,
            "--p2p-port" => options.record.p2p_port = crate::parse_flag(name, value)?,
            _ => unreachable!("install flag was checked"),
        }
    }
    options
        .record
        .validate(saved_network.is_some_and(|network| network != options.record.network))?;
    Ok(options)
}

fn install(args: &[String]) -> Result<i32, Box<dyn Error>> {
    let layout = Layout::current()?;
    let Plan {
        lighthouse,
        mut record,
        dry_run,
        wait,
        upgrade,
        ..
    } = plan(&layout, args)?;
    let units = [
        (LITEPULSE_UNIT, litepulse_unit(&layout, &record)?),
        (LIGHTHOUSE_UNIT, lighthouse_unit(&layout, &record)?),
    ];
    if dry_run {
        for (name, text) in &units {
            println!("# {}\n{text}", layout.unit(name).display());
        }
        return Ok(0);
    }

    // Check everything that can be checked before anything changes.
    if !Path::new("/run/systemd/system").is_dir() {
        return Err(
            "systemd is not running; `litepulse service` supports Linux with systemd".into(),
        );
    }
    if !Command::new("perl")
        .args(["-e", "1"])
        .status()
        .is_ok_and(|status| status.success())
    {
        return Err("perl is required by the lighthouse launcher and was not found".into());
    }
    let version = Command::new(&lighthouse).arg("--version").output().map_err(|error| {
        format!("--lighthouse could not run ({error}). Use the executable from a lighthouse-pulse archive for this architecture.")
    })?;
    if !version.status.success()
        || !String::from_utf8_lossy(&version.stdout).contains(LIGHTHOUSE_PULSE)
    {
        return Err(
            "--lighthouse is not lighthouse-pulse. Use the executable from its portable archive."
                .into(),
        );
    }
    for name in UNITS {
        let path = layout.unit(name);
        if let Ok(text) = fs::read_to_string(&path)
            && !text.starts_with(MARKER)
        {
            return Err(format!(
                "{} exists and was not written by this command; remove it first",
                path.display()
            )
            .into());
        }
    }
    if upgrade {
        // Stop the running services so their ports and programs are free.
        let _ = layout.systemctl().arg("stop").args(UNITS).status();
    }
    check_ports(&record)?;

    if layout.scope == Scope::System {
        let exists = Command::new("id")
            .args(["-u", ACCOUNT])
            .output()?
            .status
            .success();
        if !exists {
            run(Command::new("useradd").args([
                "--system",
                "--user-group",
                "--home-dir",
                "/var/lib/litepulse",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                ACCOUNT,
            ]))?;
            record.created_account = true;
        }
    }
    for directory in [
        layout.executable.parent().ok_or("no program directory")?,
        &layout.lib,
        &layout.data,
        &layout.data.join("litepulse"),
        &layout.data.join("lighthouse"),
        &layout.units,
    ] {
        fs::create_dir_all(directory)?;
    }
    place(&env::current_exe()?, &layout.executable)?;
    place(&lighthouse, &layout.lighthouse())?;
    write(&layout.launcher(), LAUNCHER.as_bytes(), 0o644)?;
    if !layout.secret().exists() {
        JwtSecret::create(layout.secret())?;
    }
    if layout.scope == Scope::System {
        run(Command::new("chown")
            .arg("-R")
            .arg(format!("{ACCOUNT}:{ACCOUNT}"))
            .arg(&layout.data))?;
    }
    for (name, text) in &units {
        write(&layout.unit(name), text.as_bytes(), 0o644)?;
    }
    write(
        &layout.record(),
        format!("{:#}\n", record.json()).as_bytes(),
        0o644,
    )?;
    let lingering = layout.scope == Scope::User && linger();
    run(layout.systemctl().arg("daemon-reload"))?;
    run(layout.systemctl().args(["enable", "--now"]).args(UNITS))?;

    let params = record.network.params();
    println!("LitePulse and lighthouse-pulse are running as background services.");
    match (layout.scope, lingering) {
        (Scope::System, _) => println!("They start at boot."),
        (Scope::User, true) => println!("They start at boot (lingering is on for this user)."),
        (Scope::User, false) => println!(
            "They start when you log in. To start them at boot, run: sudo loginctl enable-linger {}",
            env::var("USER").unwrap_or_else(|_| "$USER".into())
        ),
    }
    println!(
        "\nRPC endpoint: http://{0}\nDashboard:    http://{0}/dashboard\n\
         Check:        {1} service status\n\
         Logs:         {1} service logs -f\n\n\
         Wallet: in your wallet's settings, open the existing {2} network (chain ID {3}) and\n\
         change its RPC URL to http://{0}. Wallets refuse to add a second network\n\
         with the same chain ID, and refuse plain-http RPC URLs from web pages.",
        record.listen,
        layout.executable.display(),
        params.wallet_name,
        params.chain_id,
    );
    if let Some(wait) = wait {
        println!(
            "Waiting for a verified answer. Ctrl-C ends the wait and leaves the services running."
        );
        poll_status(&layout, &record, Some(wait))
    } else {
        Ok(0)
    }
}

/// Fails if a port the services need is taken: LitePulse's RPC, the Engine and
/// lighthouse's REST ports on loopback, and lighthouse's peer-to-peer TCP and
/// UDP port and its QUIC port on every interface.
fn check_ports(record: &Record) -> Result<(), Box<dyn Error>> {
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let tcp = [
        (record.listen, "--listen"),
        (
            SocketAddr::new(loopback, record.engine_port),
            "--engine-port",
        ),
        (
            SocketAddr::new(loopback, record.beacon_port),
            "--beacon-port",
        ),
        (SocketAddr::new(any, record.p2p_port), "--p2p-port"),
    ];
    for (address, flag) in tcp {
        TcpListener::bind(address).map_err(|error| {
            format!("TCP {address} is unavailable ({error}); choose another with {flag}")
        })?;
    }
    let quic = record
        .p2p_port
        .checked_add(1)
        .ok_or("--p2p-port leaves no QUIC port")?;
    for port in [record.p2p_port, quic] {
        let address = SocketAddr::new(any, port);
        UdpSocket::bind(address).map_err(|error| {
            format!("UDP {address} is unavailable ({error}); choose another with --p2p-port")
        })?;
    }
    Ok(())
}

/// Turns on lingering for the current user, so that the user's services start
/// at boot. Returns whether it is on.
fn linger() -> bool {
    let enabled = || {
        effective_uid().is_ok_and(|uid| {
            Command::new("loginctl")
                .args(["show-user", &uid.to_string(), "--property=Linger"])
                .output()
                .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).trim() == "Linger=yes")
        })
    };
    enabled()
        || (Command::new("loginctl")
            .arg("enable-linger")
            .status()
            .is_ok_and(|status| status.success())
            && enabled())
}

/// Copies a program into place through a temporary file and a rename, so a
/// running copy is never overwritten. Copying a file onto itself does nothing.
fn place(from: &Path, to: &Path) -> io::Result<()> {
    if let (Ok(from), Ok(to)) = (fs::canonicalize(from), fs::canonicalize(to))
        && from == to
    {
        return Ok(());
    }
    let temporary = temporary(to)?;
    fs::copy(from, &temporary)?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))?;
    fs::rename(&temporary, to)
}

fn write(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let temporary = temporary(path)?;
    fs::write(&temporary, contents)?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
    fs::rename(&temporary, path)
}

fn temporary(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("no file name"))?;
    let mut temporary = OsString::from(".");
    temporary.push(name);
    temporary.push(".new");
    Ok(path.with_file_name(temporary))
}

fn run(command: &mut Command) -> Result<(), Box<dyn Error>> {
    let status = command.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{command:?} failed: {status}").into())
    }
}

const NOT_INSTALLED: &str = "LitePulse is not installed as a service here; run `litepulse service install` (as root for system services)";

/// Whether both unit files are in place. `uninstall` removes them and keeps
/// the record, so a record alone is an earlier install's choices, not an
/// install.
fn has_units(layout: &Layout) -> bool {
    UNITS.iter().all(|name| layout.unit(name).is_file())
}

/// The install that `start`, `stop` and `uninstall` change: the system's for
/// root, the user's own otherwise.
fn installed() -> Result<(Layout, Record), Box<dyn Error>> {
    let layout = Layout::current()?;
    let record = Record::read(&layout)?.ok_or(NOT_INSTALLED)?;
    Ok((layout, record))
}

/// The install that `status` and `logs` read: as `installed`, except that a
/// user with no install of their own reads the system's.
fn readable() -> Result<(Layout, Record), Box<dyn Error>> {
    readable_from(Layout::current()?, Layout::system())
}

fn readable_from(layout: Layout, system: Layout) -> Result<(Layout, Record), Box<dyn Error>> {
    if let Some(record) = Record::read(&layout)?
        && has_units(&layout)
    {
        return Ok((layout, record));
    }
    if layout.scope == Scope::User
        && let Some(record) = Record::read(&system)?
        && has_units(&system)
    {
        return Ok((system, record));
    }
    Err(NOT_INSTALLED.into())
}

fn change(action: &str, args: &[String]) -> Result<i32, Box<dyn Error>> {
    if !args.is_empty() {
        return Err(USAGE.into());
    }
    let (layout, _) = installed()?;
    if !has_units(&layout) {
        return Err(NOT_INSTALLED.into());
    }
    run(layout.systemctl().arg(action).args(UNITS))?;
    Ok(0)
}

fn logs(args: &[String]) -> Result<i32, Box<dyn Error>> {
    let (layout, _) = readable()?;
    let mut command = layout.journalctl();
    for unit in UNITS {
        command.args(["--unit", unit]);
    }
    // journalctl's `--lines` without a number shows its default count; the
    // caller's options come after it and take precedence.
    let status = command
        .args(["--no-pager", "--lines"])
        .args(args)
        .status()?;
    Ok(status.code().unwrap_or(1))
}

fn uninstall(args: &[String]) -> Result<i32, Box<dyn Error>> {
    let purge = match args {
        [] => false,
        [flag] if flag == "--purge" => true,
        _ => return Err(USAGE.into()),
    };
    let (layout, record) = installed()?;
    let _ = layout
        .systemctl()
        .arg("disable")
        .arg("--now")
        .args(UNITS)
        .status();
    remove_units(&layout)?;
    run(layout.systemctl().arg("daemon-reload"))?;
    remove_programs(&layout)?;
    if purge {
        fs::remove_dir_all(&layout.data)?;
        if record.created_account {
            run(Command::new("userdel").arg(ACCOUNT))?;
        }
        println!(
            "Removed both services, their programs and {}{}.",
            layout.data.display(),
            if record.created_account {
                ", and the litepulse account"
            } else {
                ""
            },
        );
    } else {
        println!(
            "Removed both services and their programs. Kept the data and the recorded choices \
             in {}; `litepulse service install` uses them again. To delete them, run \
             `litepulse service uninstall --purge` with the litepulse program from a release \
             archive.",
            layout.data.display()
        );
    }
    Ok(0)
}

/// Removes the unit files this command wrote, and keeps any other.
fn remove_units(layout: &Layout) -> io::Result<()> {
    for name in UNITS {
        let path = layout.unit(name);
        match fs::read_to_string(&path) {
            Ok(text) if text.starts_with(MARKER) => fs::remove_file(&path)?,
            Ok(_) => eprintln!(
                "kept {}: it was not written by this command",
                path.display()
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Removes both programs and the launcher. The data directory stays, with
/// the install record, so that a later install uses the recorded choices.
fn remove_programs(layout: &Layout) -> io::Result<()> {
    for path in [
        layout.executable.clone(),
        layout.lighthouse(),
        layout.launcher(),
    ] {
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => (),
        }
    }
    if layout.lib != layout.data {
        let _ = fs::remove_dir(&layout.lib);
    }
    Ok(())
}

/// One unit's state from `systemctl show`.
#[derive(Debug, Default, Eq, PartialEq)]
struct UnitState {
    load: String,
    active: String,
    sub: String,
    enabled: String,
    restarts: String,
    since: String,
}

impl UnitState {
    fn parse(text: &str) -> Self {
        let properties: BTreeMap<&str, &str> = text
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        let get = |name: &str| properties.get(name).copied().unwrap_or("").to_owned();
        Self {
            load: get("LoadState"),
            active: get("ActiveState"),
            sub: get("SubState"),
            enabled: get("UnitFileState"),
            restarts: get("NRestarts"),
            since: get("ActiveEnterTimestamp"),
        }
    }

    fn running(&self) -> bool {
        self.active == "active" && self.sub == "running"
    }

    fn line(&self) -> String {
        format!(
            "{} ({}), {}, restarted {} times, since {}",
            self.active,
            self.sub,
            self.enabled,
            self.restarts,
            if self.since.is_empty() {
                "-"
            } else {
                &self.since
            },
        )
    }
}

fn unit_state(layout: &Layout, unit: &str) -> UnitState {
    layout
        .systemctl()
        .args(["show", unit, "--property=LoadState,ActiveState,SubState,UnitFileState,NRestarts,ActiveEnterTimestamp"])
        .output()
        .map(|output| UnitState::parse(&String::from_utf8_lossy(&output.stdout)))
        .unwrap_or_default()
}

/// An HTTP answer from a local service: status code, lower-case header names
/// with their values, and the body.
struct Answer {
    code: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Sends one request with `Connection: close` and reads the whole answer, at
/// most the default Beacon response budget, within `deadline`.
fn exchange(address: SocketAddr, request: &str, deadline: Duration) -> io::Result<Answer> {
    let mut stream = TcpStream::connect_timeout(&address, deadline)?;
    stream.set_read_timeout(Some(deadline))?;
    stream.set_write_timeout(Some(deadline))?;
    stream.write_all(request.as_bytes())?;
    let mut bytes = Vec::new();
    stream
        .take(BEACON_BYTES.get() as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > BEACON_BYTES.get() {
        return Err(io::Error::other("answer too large"));
    }
    parse_answer(&bytes).ok_or_else(|| io::Error::other("malformed HTTP answer"))
}

/// An absolute deadline for launchd I/O. Instant is supplied separately so
/// expiry checks can be tested without scheduler-dependent elapsed times.
fn deadline_remaining(deadline: Instant, now: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(now)
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "service deadline expired"))
}

fn exchange_until(address: SocketAddr, request: &str, deadline: Instant) -> io::Result<Answer> {
    let left = || deadline_remaining(deadline, Instant::now());
    let mut stream = TcpStream::connect_timeout(&address, left()?)?;
    let mut request = request.as_bytes();
    while !request.is_empty() {
        stream.set_write_timeout(Some(left()?))?;
        match stream.write(request) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => request = &request[n..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
    let mut bytes = Vec::new();
    let mut buffer = [0; SERVICE_IO_BUFFER];
    loop {
        stream.set_read_timeout(Some(left()?))?;
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                if bytes.len() + n > BEACON_BYTES.get() {
                    return Err(io::Error::other("answer too large"));
                }
                bytes.extend_from_slice(&buffer[..n]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
    left()?;
    if !bytes.starts_with(b"HTTP/1.1 ") && !bytes.starts_with(b"HTTP/1.0 ") {
        return Err(io::Error::other("malformed HTTP status line"));
    }
    parse_answer(&bytes).ok_or_else(|| io::Error::other("malformed HTTP answer"))
}

fn parse_answer(bytes: &[u8]) -> Option<Answer> {
    let end = bytes.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&bytes[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let code = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    Some(Answer {
        code,
        headers,
        body: bytes[end + 4..].to_vec(),
    })
}

const READY_REQUEST: &str = "GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

fn readiness_until(address: SocketAddr, deadline: Instant) -> Result<(bool, Vec<String>), String> {
    let answer = exchange_until(address, READY_REQUEST, deadline).map_err(|err| err.to_string())?;
    if !matches!(answer.code, 200 | 503)
        || answer
            .header("content-length")
            .and_then(|len| len.parse().ok())
            != Some(answer.body.len())
        || answer
            .header("content-type")
            .and_then(|kind| kind.split(';').next())
            != Some("application/json")
    {
        return Err(format!(
            "unexpected HTTP {} response to /ready",
            answer.code
        ));
    }
    let value = serde_json::from_slice::<Value>(&answer.body).map_err(|err| err.to_string())?;
    if !value["checks"].is_array() {
        return Err("no readiness checks".into());
    }
    let result = readiness_checks(answer.code, &value)?;
    deadline_remaining(deadline, Instant::now()).map_err(|err| err.to_string())?;
    Ok(result)
}

/// LitePulse's readiness: whether it is ready, and the checks that are not.
fn readiness(address: SocketAddr, deadline: Duration) -> Result<(bool, Vec<String>), String> {
    let answer = exchange(address, READY_REQUEST, deadline).map_err(|error| error.to_string())?;
    let value: Value = serde_json::from_slice(&answer.body).map_err(|error| error.to_string())?;
    readiness_checks(answer.code, &value)
}

fn readiness_checks(code: u16, value: &Value) -> Result<(bool, Vec<String>), String> {
    let ready = value["ready"].as_bool().ok_or("no `ready` field")?;
    if ready != (code == 200) {
        return Err(format!("HTTP {code} disagrees with ready={ready}"));
    }
    let mut waiting: Vec<_> = value["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|check| check["ok"] != Value::Bool(true))
        .map(|check| {
            format!(
                "{} {}: {}",
                check["id"].as_str().unwrap_or("?"),
                check["state"].as_str().unwrap_or("?"),
                check["detail"].as_str().unwrap_or(""),
            )
        })
        .collect();
    if !ready && let Some(action) = value["nextAction"].as_str() {
        waiting.push(action.to_owned());
    }
    Ok((ready, waiting))
}

/// Reads the probe address's balance at `latest` and returns the balance with
/// the block the service verified it against.
fn balance(address: SocketAddr, deadline: Duration) -> Result<String, String> {
    balance_with(|request| exchange(address, request, deadline))
}

fn balance_with(send: impl FnOnce(&str) -> io::Result<Answer>) -> Result<String, String> {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [PROBE_ADDRESS, "latest"],
    })
    .to_string();
    let request = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let answer = send(&request).map_err(|error| error.to_string())?;
    let value: Value = serde_json::from_slice(&answer.body).map_err(|error| error.to_string())?;
    let quantity = value["result"]
        .as_str()
        .filter(|quantity| quantity.starts_with("0x"))
        .ok_or_else(|| format!("no balance: {}", value["error"]))?;
    let hash = answer
        .header("x-litepulse-state-block-hash")
        .filter(|hash| hash.len() == 66 && hash.starts_with("0x"))
        .ok_or("the answer names no verified block")?;
    let number = answer
        .header("x-litepulse-state-block-number")
        .unwrap_or("?");
    Ok(format!("{quantity} wei at block {number} ({hash})"))
}

/// No deadline, or an elapsed-time budget for status polling.
#[derive(Clone, Copy, Debug, PartialEq)]
struct WaitLimit(Option<Duration>);

impl WaitLimit {
    fn parse(seconds: Option<&str>) -> Result<Self, Box<dyn Error>> {
        seconds.map(|value| value.parse().map(Duration::from_secs)
            .map_err(|_| "--wait needs a whole number of seconds. Omit the number to wait until a verified read."))
            .transpose().map(Self).map_err(Into::into)
    }
}

fn status_wait(args: &[String]) -> Result<Option<WaitLimit>, Box<dyn Error>> {
    match args {
        [] => Ok(None),
        [flag] if flag == "--wait" => Ok(Some(WaitLimit(None))),
        [flag, seconds] if flag == "--wait" => WaitLimit::parse(Some(seconds)).map(Some),
        _ => Err("Unknown service status option. Use --wait with optional seconds.".into()),
    }
}

fn status(args: &[String]) -> Result<i32, Box<dyn Error>> {
    let wait = status_wait(args)?;
    let (layout, record) = readable()?;
    record.validate(false)?;
    poll_status(&layout, &record, wait)
}

fn poll_status(
    layout: &Layout,
    record: &Record,
    wait: Option<WaitLimit>,
) -> Result<i32, Box<dyn Error>> {
    poll_status_with(record, wait, false, None, || {
        Ok(UNITS
            .iter()
            .map(|&unit| {
                let state = unit_state(layout, unit);
                ServiceState {
                    name: unit.to_owned(),
                    running: state.running(),
                    failed: state.active == "failed",
                    description: state.line(),
                }
            })
            .collect())
    })
}

struct ServiceState {
    name: String,
    running: bool,
    failed: bool,
    description: String,
}

/// `require_beacon` adds a reachable lighthouse REST probe to the success
/// condition. launchd reports the launcher shell's PID, which outlives a
/// stopped lighthouse child, so the macOS backend sets it; systemd's unit
/// states keep the Linux condition as it was.
///
/// The macOS backend passes an absolute wait limit shared with its job query.
/// Linux uses its existing elapsed-time polling and socket timeouts.
fn poll_status_with(
    record: &Record,
    wait: Option<WaitLimit>,
    require_beacon: bool,
    limit: Option<Instant>,
    services: impl Fn() -> Result<Vec<ServiceState>, Box<dyn Error>>,
) -> Result<i32, Box<dyn Error>> {
    let started = Instant::now();
    let deadline = |own| {
        let deadline = Instant::now() + own;
        limit.map_or(deadline, |limit| deadline.min(limit))
    };
    // The probe deadline: the probe's own, or less when the limit is nearer.
    // An expired limit leaves no time, which the probes report as an error.
    let within = |own: Duration| -> Result<Duration, String> {
        match limit {
            None => Ok(own),
            Some(limit) => Some(limit.saturating_duration_since(Instant::now()))
                .filter(|left| !left.is_zero())
                .map(|left| left.min(own))
                .ok_or_else(|| "the --wait limit has passed".to_owned()),
        }
    };
    let mut last_waiting = String::new();
    loop {
        let units = services()?;
        let failed = units.iter().any(|state| state.failed);
        let running = units.iter().all(|state| state.running);
        let beacon = Beacon::new(&record.beacon_url(), BEACON_BYTES)
            .map_err(|error| error.to_string())
            .and_then(|beacon| {
                let until = deadline(BEACON_DEADLINE);
                let sync = beacon.syncing(until).map_err(|error| error.to_string())?;
                let peers = beacon
                    .peer_count(until)
                    .map_err(|error| error.to_string())?;
                Ok(format!(
                    "head slot {}, {} slots behind, {}{}, {peers} peers",
                    sync.head_slot,
                    sync.sync_distance,
                    if sync.is_syncing { "syncing" } else { "synced" },
                    if sync.is_optimistic {
                        ", optimistic"
                    } else {
                        ""
                    },
                ))
            });
        let ready = if require_beacon {
            readiness_until(record.listen, deadline(RPC_DEADLINE))
        } else {
            readiness(record.listen, RPC_DEADLINE)
        };
        let checked = match &ready {
            Ok((true, _)) if require_beacon => Some(balance_with(|request| {
                exchange_until(record.listen, request, deadline(RPC_DEADLINE))
            })),
            Ok((true, _)) => Some(balance(record.listen, RPC_DEADLINE)),
            _ => None,
        };
        let good = running
            && matches!(checked, Some(Ok(_)))
            && (!require_beacon || beacon.is_ok())
            && limit.is_none_or(|limit| Instant::now() < limit);
        let in_time = limit.map_or_else(
            || {
                wait.is_some_and(|WaitLimit(limit)| {
                    limit.is_none_or(|limit| started.elapsed() < limit)
                })
            },
            |limit| Instant::now() < limit,
        );
        if !good && !failed && in_time {
            let waiting = match &ready {
                Ok((_, waiting)) if !waiting.is_empty() => waiting.join("; "),
                Ok(_) => match (&checked, &beacon) {
                    (Some(Ok(_)), Err(error)) if require_beacon => {
                        format!("lighthouse-pulse REST: {error}")
                    }
                    _ => "the balance check".to_owned(),
                },
                Err(error) => {
                    format!("LitePulse: {error}. Check the service with litepulse service logs.")
                }
            };
            if waiting != last_waiting {
                println!("waiting: {waiting}");
                last_waiting = waiting;
            }
            thread::sleep(within(STATUS_POLL_INTERVAL).unwrap_or_default());
            continue;
        }
        for state in &units {
            println!("{:<30} {}", state.name, state.description);
        }
        match beacon {
            Ok(line) => println!("lighthouse-pulse {}: {line}", record.beacon_url()),
            Err(error) => println!(
                "lighthouse-pulse {}: unreachable ({error})",
                record.beacon_url()
            ),
        }
        let endpoint = format!("http://{}", record.listen);
        match &ready {
            Ok((true, _)) => println!("LitePulse {endpoint}: ready"),
            Ok((false, waiting)) => {
                println!("LitePulse {endpoint}: not ready: {}", waiting.join("; "))
            }
            Err(error) => println!("LitePulse {endpoint}: unreachable ({error})"),
        }
        match &checked {
            Some(Ok(line)) => println!("Verified balance of {PROBE_ADDRESS}: {line}"),
            Some(Err(error)) => println!(
                "Balance check failed: {error}. Retry with litepulse service status --wait."
            ),
            None => (),
        }
        return Ok(if good { 0 } else { 1 });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user_layout() -> Layout {
        Layout::user(Path::new("/home/u"), None, None)
    }

    #[test]
    fn places_files_by_scope_and_honours_absolute_xdg_directories() {
        let layout = user_layout();
        assert_eq!(layout.executable, Path::new("/home/u/.local/bin/litepulse"));
        assert_eq!(layout.data, Path::new("/home/u/.local/share/litepulse"));
        assert_eq!(layout.units, Path::new("/home/u/.config/systemd/user"));
        assert_eq!(
            layout.lighthouse(),
            Path::new("/home/u/.local/lib/litepulse/lighthouse")
        );
        let xdg = Layout::user(
            Path::new("/home/u"),
            Some("/srv/data".into()),
            Some("relative/config".into()),
        );
        assert_eq!(xdg.data, Path::new("/srv/data/litepulse"));
        assert_eq!(xdg.units, Path::new("/home/u/.config/systemd/user"));
        let system = Layout::system();
        assert_eq!(system.lib, Path::new("/usr/local/lib/litepulse"));
        assert_eq!(system.secret(), Path::new("/var/lib/litepulse/jwt.hex"));

        // No installed file is another file or directory, or inside one: the
        // programs once landed on lighthouse's database directory.
        for layout in [user_layout(), xdg, system] {
            let paths = [
                layout.executable.clone(),
                layout.lighthouse(),
                layout.launcher(),
                layout.secret(),
                layout.record(),
                layout.data.join("litepulse"),
                layout.data.join("lighthouse"),
                layout.unit(LITEPULSE_UNIT),
                layout.unit(LIGHTHOUSE_UNIT),
            ];
            for (i, a) in paths.iter().enumerate() {
                for b in &paths[i + 1..] {
                    assert!(!a.starts_with(b) && !b.starts_with(a), "{a:?} and {b:?}");
                }
            }
        }
    }

    #[test]
    fn writes_both_units_for_each_scope() {
        let record = Record::default();
        let system = Layout::system();
        let unit = litepulse_unit(&system, &record).unwrap();
        assert!(unit.starts_with(MARKER));
        for line in [
            "User=litepulse",
            "ExecStart=\"/usr/local/bin/litepulse\" --network pulsechain --listen 127.0.0.1:8545 \
             --beacon http://127.0.0.1:5052 --datadir \"/var/lib/litepulse/litepulse\" \
             --disk.watch \"/var/lib/litepulse/lighthouse\" --authrpc.listen 127.0.0.1:8551 \
             --authrpc.jwtsecret \"/var/lib/litepulse/jwt.hex\"",
            "Restart=on-failure",
            "RestartSec=35s",
            "WantedBy=multi-user.target",
        ] {
            assert!(
                unit.lines().any(|candidate| candidate == line),
                "{line}\n{unit}"
            );
        }
        let unit = lighthouse_unit(&system, &record).unwrap();
        for line in [
            "Environment=\"LH_BINARY=/usr/local/lib/litepulse/lighthouse\"",
            "Environment=\"LH_NETWORK=pulsechain\"",
            "Environment=\"LH_CHECKPOINT_URL=https://checkpoint.pulsechain.com\"",
            "Environment=\"LH_EXECUTION_ENDPOINT=http://127.0.0.1:8551\"",
            "Environment=\"LH_JWT=/var/lib/litepulse/jwt.hex\"",
            "Environment=\"LH_HTTP_ADDRESS=127.0.0.1\"",
            "Environment=\"LH_HTTP_PORT=5052\"",
            "Environment=\"LH_P2P_PORT=9000\"",
            "Environment=\"LH_DB_BUDGET_MB=2000\"",
            "ExecStart=/bin/sh \"/usr/local/lib/litepulse/lighthouse-run.sh\"",
            "Restart=on-failure",
            "TimeoutStopSec=3min",
        ] {
            assert!(
                unit.lines().any(|candidate| candidate == line),
                "{line}\n{unit}"
            );
        }
        let testnet = Record {
            network: Network::PulseChainTestnetV4,
            ..Record::default()
        };
        let user = user_layout();
        let unit = lighthouse_unit(&user, &testnet).unwrap();
        assert!(unit.contains("Environment=\"LH_NETWORK=pulsechain_testnet_v4\"\n"));
        assert!(unit.contains("checkpoint.v4.testnet.pulsechain.com"));
        assert!(!unit.contains("User="));
        assert!(unit.ends_with("WantedBy=default.target\n"));
        let unit = litepulse_unit(&user, &testnet).unwrap();
        assert!(unit.contains(" --network pulsechain-testnet-v4 "));

        // System units are sandboxed with only the data directory writable;
        // user units are not (a user manager needs user namespaces for it).
        for unit in [
            litepulse_unit(&system, &record).unwrap(),
            lighthouse_unit(&system, &record).unwrap(),
        ] {
            let service = unit.split("[Install]").next().unwrap();
            for line in SYSTEM_SANDBOX.lines().filter(|line| !line.starts_with('#')) {
                assert!(service.lines().any(|candidate| candidate == line), "{line}");
            }
            assert!(service.contains("\nReadWritePaths=\"/var/lib/litepulse\"\n"));
            assert_eq!(service.matches("ReadWritePaths=").count(), 1);
        }
        for unit in [
            litepulse_unit(&user, &record).unwrap(),
            lighthouse_unit(&user, &record).unwrap(),
        ] {
            assert!(unit.contains("NoNewPrivileges=yes\n"));
            assert!(!unit.contains("ProtectSystem") && !unit.contains("ReadWritePaths"));
        }
    }

    #[test]
    fn refuses_paths_that_unit_files_would_change() {
        assert_eq!(word(Path::new("/home/a b/x")).unwrap(), "\"/home/a b/x\"");
        for path in [
            "/home/a%b",
            "/home/a$b",
            "/home/a\"b",
            "/home/a\\b",
            "/home/a,b",
            "/home/a\nb",
        ] {
            assert!(word(Path::new(path)).is_err(), "{path:?}");
            let layout = Layout::user(Path::new(path), None, None);
            assert!(litepulse_unit(&layout, &Record::default()).is_err());
            assert!(lighthouse_unit(&layout, &Record::default()).is_err());
        }
    }

    #[test]
    fn matches_the_compose_stack_lighthouse_settings() {
        let compose = include_str!("../../../deploy/docker-compose.yml");
        for (name, value) in COMPOSE_LIGHTHOUSE {
            // Compose's `${NAME-value}` keeps an empty setting; `${NAME:-value}` does not.
            let default = if name == "LIGHTHOUSE_EXTRA_FLAGS" {
                format!("{name}: ${{{name}-{value}}}")
            } else {
                format!("{name}: ${{{name}:-{value}}}")
            };
            assert!(compose.contains(&default), "{default}");
        }
        let lighthouse = compose.split("\n  lighthouse:\n").nth(1).unwrap();
        assert!(
            lighthouse
                .split("\n  prysm:")
                .next()
                .unwrap()
                .contains("stop_grace_period: 3m")
        );
        // The launcher reads every LH_* setting the units pass.
        let unit = lighthouse_unit(&Layout::system(), &Record::default()).unwrap();
        for line in unit
            .lines()
            .filter_map(|line| line.strip_prefix("Environment=\""))
        {
            let name = line.split('=').next().unwrap();
            assert!(LAUNCHER.contains(&format!("${{{name}")), "{name}");
        }
    }

    #[test]
    fn status_reads_the_users_install_then_the_systems() {
        let root = env::temp_dir().join(format!("litepulse-readable-{}", std::process::id()));
        let user = Layout::user(&root.join("home"), None, None);
        let system = Layout {
            scope: Scope::System,
            data: root.join("system"),
            units: root.join("system-units"),
            ..Layout::system()
        };
        let save = |layout: &Layout, record: &Record| {
            fs::create_dir_all(&layout.data).unwrap();
            fs::create_dir_all(&layout.units).unwrap();
            write(
                &layout.record(),
                record.json().to_string().as_bytes(),
                0o644,
            )
            .unwrap();
            for name in UNITS {
                write(&layout.unit(name), MARKER.as_bytes(), 0o644).unwrap();
            }
        };
        assert!(readable_from(user.clone(), system.clone()).is_err());
        // Root never falls back: its own install is the system's.
        assert!(readable_from(system.clone(), user.clone()).is_err());
        let testnet = Record {
            network: Network::PulseChainTestnetV4,
            ..Record::default()
        };
        save(&system, &testnet);
        let (layout, record) = readable_from(user.clone(), system.clone()).unwrap();
        assert_eq!((layout, record), (system.clone(), testnet.clone()));
        save(&user, &Record::default());
        let (layout, record) = readable_from(user.clone(), system.clone()).unwrap();
        assert_eq!((layout, record), (user.clone(), Record::default()));
        // A record that `uninstall` kept, without units, is not an install.
        remove_units(&user).unwrap();
        let (layout, record) = readable_from(user.clone(), system.clone()).unwrap();
        assert_eq!((layout, record), (system.clone(), testnet));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn uninstall_keeps_the_record_and_a_later_install_reuses_its_choices() {
        let root = env::temp_dir().join(format!("litepulse-reinstall-{}", std::process::id()));
        let layout = Layout::user(&root.join("home"), None, None);
        let args = |list: &[&str]| list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        let chosen = Record {
            network: Network::PulseChainTestnetV4,
            listen: "127.0.0.1:8546".parse().unwrap(),
            engine_port: 8552,
            beacon_port: 5053,
            p2p_port: 9100,
            created_account: true,
        };
        // The files an install writes, as install() writes them.
        for directory in [
            layout.executable.parent().unwrap(),
            &layout.lib,
            &layout.data,
            &layout.units,
        ] {
            fs::create_dir_all(directory).unwrap();
        }
        for program in [&layout.executable, &layout.lighthouse(), &layout.launcher()] {
            write(program, b"program", 0o755).unwrap();
        }
        for (name, text) in [
            (LITEPULSE_UNIT, litepulse_unit(&layout, &chosen).unwrap()),
            (LIGHTHOUSE_UNIT, lighthouse_unit(&layout, &chosen).unwrap()),
        ] {
            write(&layout.unit(name), text.as_bytes(), 0o644).unwrap();
        }
        write(
            &layout.record(),
            format!("{:#}\n", chosen.json()).as_bytes(),
            0o644,
        )
        .unwrap();
        // An upgrade without --lighthouse keeps the installed program.
        let upgrade = plan(&layout, &[]).unwrap();
        assert!(upgrade.upgrade);
        assert_eq!(upgrade.lighthouse, layout.lighthouse());
        assert_eq!(upgrade.record, chosen);

        // uninstall's file steps, without --purge.
        remove_units(&layout).unwrap();
        remove_programs(&layout).unwrap();
        for gone in [
            layout.unit(LITEPULSE_UNIT),
            layout.unit(LIGHTHOUSE_UNIT),
            layout.executable.clone(),
            layout.lighthouse(),
            layout.launcher(),
        ] {
            assert!(!gone.exists(), "{gone:?}");
        }
        assert!(layout.record().is_file());
        assert!(!has_units(&layout));

        // The lighthouse program is gone, so an install needs --lighthouse
        // again; with it and no other option, the recorded choices return.
        assert!(plan(&layout, &[]).is_err());
        let again = plan(&layout, &args(&["--lighthouse", "/tmp/lh"])).unwrap();
        assert_eq!(again.lighthouse, PathBuf::from("/tmp/lh"));
        assert_eq!(again.record, chosen);
        let changed = plan(
            &layout,
            &args(&["--lighthouse", "/tmp/lh", "--beacon-port", "5054"]),
        )
        .unwrap();
        assert_eq!(
            changed.record,
            Record {
                beacon_port: 5054,
                ..chosen
            }
        );
        let different_network = plan(
            &layout,
            &args(&["--lighthouse", "/tmp/lh", "--network", "pulsechain"]),
        )
        .err()
        .expect("an uninstall preserves the data's network");
        assert!(
            different_network
                .to_string()
                .contains("--network differs from service.json")
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn status_waits_never_until_done_or_for_a_bound() {
        let args = |list: &[&str]| list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        assert_eq!(status_wait(&args(&[])).unwrap(), None);
        assert_eq!(
            status_wait(&args(&["--wait"])).unwrap(),
            Some(WaitLimit(None))
        );
        assert_eq!(
            status_wait(&args(&["--wait", "90"])).unwrap(),
            Some(WaitLimit(Some(Duration::from_secs(90))))
        );
        for refused in [
            &["--wait", "soon"][..],
            &["--wait", "-1"],
            &["90"],
            &["--wait", "1", "2"],
        ] {
            assert!(status_wait(&args(refused)).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn installer_installs_this_version_and_the_compose_stack_lighthouse() {
        let installer = include_str!("../../../deploy/install.sh");
        let compose = include_str!("../../../deploy/docker-compose.yml");
        let version = env!("CARGO_PKG_VERSION");
        assert!(installer.contains(&format!(
            "LITEPULSE_VERSION=${{LITEPULSE_VERSION:-v{version}}}\n"
        )));
        let lighthouse = installer
            .split("\nLIGHTHOUSE_VERSION=")
            .nth(1)
            .and_then(|rest| rest.lines().next())
            .unwrap();
        assert!(compose.contains(&format!("${{LIGHTHOUSE_PULSE_VERSION:-{lighthouse}}}")));
        assert!(installer.contains("\"$litepulse\" service install --lighthouse"));
    }

    #[test]
    fn reads_install_options_over_the_previous_record() {
        let args = |list: &[&str]| list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        let options = install_options(
            &args(&[
                "--lighthouse",
                "/tmp/lh",
                "--network",
                "pulsechain-testnet-v4",
                "--p2p-port",
                "9100",
            ]),
            None,
            None,
        )
        .unwrap();
        assert_eq!(options.lighthouse, Some(PathBuf::from("/tmp/lh")));
        assert_eq!(options.record.network, Network::PulseChainTestnetV4);
        assert_eq!(options.record.p2p_port, 9100);
        assert_eq!(options.record.beacon_port, BEACON_PORT);
        let previous = Record {
            beacon_port: 5053,
            created_account: true,
            ..Record::default()
        };
        let options = install_options(&args(&["--dry-run"]), Some(previous.clone()), None).unwrap();
        assert!(options.dry_run);
        assert_eq!(options.record, previous);
        for refused in [
            &["--p2p-port", "65535"][..],
            &["--engine-port", "0"],
            &["--listen", "0.0.0.0:8545"],
            &["--network", "mainnet"],
            &["--bogus", "1"],
            &["--lighthouse"],
        ] {
            assert!(
                install_options(&args(refused), None, None).is_err(),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn install_checks_ports_and_network_before_writing_a_plan() {
        for (args, previous, reason) in [
            (&["--listen", "127.0.0.1:0"][..], None, "fixed nonzero port"),
            (&["--engine-port", "8545"], None, "separate port"),
            (
                &["--engine-port", "0"],
                None,
                "--engine-port must be nonzero",
            ),
            (
                &["--beacon-port", "0"],
                None,
                "--beacon-port must be nonzero",
            ),
            (&["--p2p-port", "65535"], None, "next port for QUIC"),
            (
                &["--network", "pulsechain-testnet-v4"],
                Some(Record::default()),
                "service.json",
            ),
        ] {
            let args: Vec<_> = args.iter().map(|value| (*value).to_owned()).collect();
            let error = install_options(&args, previous, None)
                .err()
                .expect("invalid plan");
            assert!(error.to_string().contains(reason), "{error}");
        }
    }

    #[test]
    fn archive_install_can_wait_for_its_own_verified_read() {
        let args = ["--lighthouse", "fixture", "--wait", "90", "--dry-run"].map(str::to_owned);
        let options = install_options(&args, None, None).unwrap();
        assert!(options.dry_run);
        assert_eq!(options.wait, Some(WaitLimit(Some(Duration::from_secs(90)))));
        assert!(install_options(&["--wait".to_owned(), "soon".to_owned()], None, None).is_err());
    }

    #[test]
    fn install_records_read_back_and_refuse_partial_ones() {
        let record = Record {
            network: Network::PulseChainTestnetV4,
            listen: "127.0.0.1:8546".parse().unwrap(),
            engine_port: 8552,
            beacon_port: 5053,
            p2p_port: 9100,
            created_account: true,
        };
        assert_eq!(Record::parse(&record.json()), Some(record.clone()));
        let mut partial = record.json();
        partial.as_object_mut().unwrap().remove("p2pPort");
        assert_eq!(Record::parse(&partial), None);
    }

    #[test]
    fn reads_unit_states_and_http_answers() {
        let state = UnitState::parse(
            "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n\
             NRestarts=2\nActiveEnterTimestamp=Sat 2026-12-05 01:00:00 UTC\n",
        );
        assert!(state.running());
        assert_eq!(state.restarts, "2");
        assert!(!UnitState::parse("ActiveState=activating\nSubState=auto-restart\n").running());
        let answer = parse_answer(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-LitePulse-State-Block-Hash: 0xab\r\n\r\n{}",
        )
        .unwrap();
        assert_eq!(answer.code, 200);
        assert_eq!(answer.header("x-litepulse-state-block-hash"), Some("0xab"));
        assert_eq!(answer.body, b"{}");
        assert!(parse_answer(b"HTTP/1.1 200 OK\r\n").is_none());
    }

    /// Serves one canned answer to one connection and returns the address and
    /// the request it received.
    fn serve_once(answer: String) -> (SocketAddr, thread::JoinHandle<String>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = vec![0; 4096];
            let read = stream.read(&mut request).unwrap();
            stream.write_all(answer.as_bytes()).unwrap();
            String::from_utf8_lossy(&request[..read]).into_owned()
        });
        (address, handle)
    }

    fn http(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn reports_readiness_and_only_a_balance_that_names_its_verified_block() {
        let ready =
            r#"{"ready":true,"checks":[{"id":"head","ok":true,"state":"ok","detail":"x"}]}"#;
        let (address, request) = serve_once(http("200 OK", "", ready));
        assert_eq!(readiness(address, RPC_DEADLINE), Ok((true, Vec::new())));
        assert!(
            request
                .join()
                .unwrap()
                .starts_with("GET /ready HTTP/1.1\r\nHost: localhost\r\n")
        );
        let waiting = r#"{"ready":false,"checks":[{"id":"peers","ok":false,"state":"pending","detail":"no peer"}]}"#;
        let (address, _) = serve_once(http("503 Service Unavailable", "", waiting));
        assert_eq!(
            readiness(address, RPC_DEADLINE),
            Ok((false, vec!["peers pending: no peer".to_owned()]))
        );
        // A status code that contradicts the body is not believed.
        let (address, _) = serve_once(http("200 OK", "", waiting));
        assert!(readiness(address, RPC_DEADLINE).is_err());

        let hash = format!("0x{}", "ab".repeat(32));
        let pinned = format!(
            "x-litepulse-state-block-hash: {hash}\r\nx-litepulse-state-block-number: 0x10\r\n"
        );
        let result = r#"{"jsonrpc":"2.0","id":1,"result":"0x5"}"#;
        let (address, request) = serve_once(http("200 OK", &pinned, result));
        assert_eq!(
            balance(address, RPC_DEADLINE),
            Ok(format!("0x5 wei at block 0x10 ({hash})"))
        );
        let request = request.join().unwrap();
        assert!(
            request.contains(r#""method":"eth_getBalance""#),
            "{request}"
        );
        assert!(request.contains(PROBE_ADDRESS));
        // Without the verified block, or with an error, there is no balance to report.
        let (address, _) = serve_once(http("200 OK", "", result));
        assert!(balance(address, RPC_DEADLINE).is_err());
        let short = "x-litepulse-state-block-hash: 0xab\r\n";
        let (address, _) = serve_once(http("200 OK", short, result));
        assert!(balance(address, RPC_DEADLINE).is_err());
        let error = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"no head yet"}}"#;
        let (address, _) = serve_once(http("200 OK", &pinned, error));
        assert!(
            balance(address, RPC_DEADLINE)
                .unwrap_err()
                .contains("no head yet")
        );
    }

    #[test]
    fn status_success_can_require_the_beacon_probe() {
        // LitePulse answers readiness and a verified balance; nothing listens
        // on the Beacon REST port.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let listen = listener.local_addr().unwrap();
        let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let beacon_port = closed.local_addr().unwrap().port();
        drop(closed);
        let ready = r#"{"ready":true,"checks":[]}"#;
        let hash = format!("0x{}", "ab".repeat(32));
        let pinned = format!("x-litepulse-state-block-hash: {hash}\r\n");
        let result = r#"{"jsonrpc":"2.0","id":1,"result":"0x5"}"#;
        let server = thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = vec![0; 4096];
                let read = stream.read(&mut request).unwrap();
                let answer = if request[..read].starts_with(b"GET /ready") {
                    http("200 OK", "Content-Type: application/json\r\n", ready)
                } else {
                    http("200 OK", &pinned, result)
                };
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        let record = Record {
            listen,
            beacon_port,
            ..Record::default()
        };
        let running = || {
            Ok(vec![ServiceState {
                name: "unit".to_owned(),
                running: true,
                failed: false,
                description: "running".to_owned(),
            }])
        };
        // systemd's condition is unchanged; launchd's adds the Beacon probe.
        assert_eq!(
            poll_status_with(&record, None, false, None, running).unwrap(),
            0
        );
        assert_eq!(
            poll_status_with(&record, None, true, None, running).unwrap(),
            1
        );
        server.join().unwrap();
    }

    #[test]
    fn deadline_expiry_uses_the_same_instant_on_every_read() {
        let start = Instant::now();
        let tick = Duration::from_millis(1);
        let deadline = start + tick * 2;
        assert_eq!(deadline_remaining(deadline, start).unwrap(), tick * 2);
        assert_eq!(deadline_remaining(deadline, start + tick).unwrap(), tick);
        assert_eq!(
            deadline_remaining(deadline, deadline).unwrap_err().kind(),
            io::ErrorKind::TimedOut,
        );
        let address = (Ipv4Addr::LOCALHOST, settings::LISTEN.port()).into();
        assert!(readiness_until(address, start).is_err());
    }

    #[test]
    fn serving_proof_accepts_syncing_and_refuses_unrelated_http_errors() {
        let headers = "Content-Type: application/json\r\n";
        let body = r#"{"ready":false,"checks":[]}"#;
        let (address, request) = serve_once(http("503 Service Unavailable", headers, body));
        assert_eq!(
            readiness_until(address, Instant::now() + RPC_DEADLINE),
            Ok((false, vec![]))
        );
        request.join().unwrap();
        let (address, request) = serve_once(http("404 Not Found", headers, body));
        assert!(readiness_until(address, Instant::now() + RPC_DEADLINE).is_err());
        request.join().unwrap();
    }
}
