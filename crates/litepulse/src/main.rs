#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    env,
    error::Error,
    fs::File,
    io,
    net::{SocketAddr, TcpListener},
    num::{NonZeroU64, NonZeroUsize},
    path::PathBuf,
    str::FromStr,
    sync::{Arc, RwLock, mpsc},
    thread::{self, JoinHandle},
    time::Instant,
};

use litepulse_verify::{consensus::HeadAuthority, network::Network};
use serde_json::{Value, json};

use litepulse::{
    CacheLimits, RequestTrace, Rpc,
    access::{Access, Allowed},
    dashboard,
    disk::{self, DiskGuard, DiskLimits, DiskUsage},
    engine::Engine,
    follow::Follower,
    head::{Beacon, HeaderWindow, WindowConfig},
    jwt::JwtSecret,
    limits, managed_peers,
    peers::PeerPool,
    privacy::{Mode, Policy},
    read::Keccak,
    retention::Usage as StoreUsage,
    runtime::{Drain, Server, Shutdown},
    serve::{Request, Response},
    status::{STATUS_POLL_BUDGET, STATUS_POLL_INTERVAL, Status},
    submit::Relay,
};

mod service;
mod settings;
mod startup;

use settings::Flag;

struct Settings {
    privacy: Value,
    address: SocketAddr,
    access: Access,
    relay: Relay,
    source: Option<(Source, managed_peers::Config)>,
    http_connections: NonZeroUsize,
    engine: Option<(SocketAddr, JwtSecret, NonZeroUsize)>,
    cache: Option<CacheLimits>,
    request_trace: Option<PathBuf>,
    trace_file_bytes: Option<NonZeroU64>,
    measure_peer_order: bool,
}

struct Source {
    follower: Arc<Follower>,
    disk: Arc<DiskGuard>,
    disk_limit: u64,
    peer_discovery_memory: usize,
    _data_owner: File,
}

fn settings(authority: HeadAuthority<Keccak>) -> Result<Option<Settings>, Box<dyn Error>> {
    let flags = settings::Flags::new();
    let mut args = env::args_os().skip(1);
    let mut network = Network::DEFAULT;
    let mut relay = Relay::default();
    let mut address = settings::LISTEN;
    let mut beacon = None;
    let mut response_bytes = limits::BEACON_BYTES;
    let mut peers = None::<PathBuf>;
    let mut discovery = true;
    let mut mode = None;
    let mut proxy = None;
    let mut datadir = PathBuf::from(settings::DATADIR);
    let mut auth_address = None::<SocketAddr>;
    let mut jwt_secret = None::<PathBuf>;
    let mut http_connections = limits::HTTP_CONNECTIONS;
    let mut hosts = Allowed::parse(litepulse::access::DEFAULT_HOSTS);
    let mut origins = Allowed::parse("");
    let mut http_secret = None::<PathBuf>;
    let mut unauthenticated = false;
    let mut engine_connections = limits::AUTH_CONNECTIONS;
    let mut has_engine_connections = false;
    let mut allow_engine_nonloopback = false;
    let mut header_bytes = limits::HEADER_BYTES;
    let mut cache = settings::cache();
    let mut windows = WindowConfig::default();
    let mut disk_limits = DiskLimits::default();
    let mut watched = Vec::new();
    let mut request_trace = env::var_os("LITEPULSE_TRACE_REQUESTS")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    let mut trace_file_bytes = None;
    let mut measure_peer_order =
        env::var_os("LITEPULSE_MEASURE_PEER_ORDER").is_some_and(|value| value == "1");
    while let Some(name) = args.next() {
        let name = name
            .to_str()
            .ok_or("Option names must be text. Run litepulse --help.")?;
        let flag = flags
            .get(name)
            .ok_or_else(|| format!("{name} is not a LitePulse option. Run litepulse --help."))?;
        if matches!(flag, Flag::Help) {
            return Ok(None);
        }
        if matches!(flag, Flag::NoDiscovery) {
            discovery = false;
            continue;
        }
        if matches!(flag, Flag::NoTransactionRelay) {
            relay = Relay::Off;
            continue;
        }
        if matches!(flag, Flag::HttpUnauthenticated) {
            unauthenticated = true;
            continue;
        }
        if matches!(flag, Flag::MeasurePeerOrder) {
            measure_peer_order = true;
            continue;
        }
        if matches!(flag, Flag::AuthNonLoopback) {
            allow_engine_nonloopback = true;
            continue;
        }
        let value = args
            .next()
            .filter(|value| {
                (!value.is_empty()
                    || matches!(flag, Flag::HttpHosts | Flag::HttpOrigins | Flag::DiskWatch))
                    && !value
                        .to_str()
                        .is_some_and(|value| value.starts_with("--") || value == "-h")
            })
            .ok_or_else(|| {
                format!("{name} needs a value. Run litepulse --help for the accepted format.")
            })?;
        match flag {
            Flag::Peers => peers = Some(value.into()),
            Flag::DataDir => datadir = value.into(),
            Flag::AuthJwt => jwt_secret = Some(value.into()),
            Flag::HttpJwt => http_secret = Some(value.into()),
            Flag::TraceRequests => request_trace = Some(value.into()),
            flag => {
                let value = value
                    .to_str()
                    .ok_or_else(|| format!("{name} requires text. Run litepulse --help."))?;
                match flag {
                    Flag::Network => {
                        network = Network::from_name(value).ok_or(
                            "--network is unknown. Use pulsechain or pulsechain-testnet-v4.",
                        )?;
                    }
                    Flag::Privacy => {
                        if mode.replace(Mode::parse(value)?).is_some() {
                            return Err("Duplicate --privacy".into());
                        }
                    }
                    Flag::TorProxy => {
                        if proxy
                            .replace(parse_flag::<SocketAddr>(name, value)?)
                            .is_some()
                        {
                            return Err("Duplicate --tor-proxy".into());
                        }
                    }
                    Flag::Listen => address = parse_flag(name, value)?,
                    Flag::HttpConnections => http_connections = parse_positive(name, value)?,
                    Flag::HttpHosts => hosts = Allowed::parse(value),
                    Flag::HttpOrigins => origins = Allowed::parse(value),
                    Flag::AuthConnections => {
                        engine_connections = parse_positive(name, value)?;
                        has_engine_connections = true;
                    }
                    Flag::HeadersBytes => header_bytes = parse_positive(name, value)?,
                    Flag::BodyBytes => cache.body_bytes = parse_positive(name, value)?,
                    Flag::ReceiptBytes => cache.receipt_bytes = parse_positive(name, value)?,
                    Flag::StateBytes => cache.state_bytes = parse_positive(name, value)?,
                    Flag::AuthListen => auth_address = Some(parse_flag(name, value)?),
                    Flag::Beacon => beacon = Some(value.to_owned()),
                    Flag::BeaconBytes => response_bytes = parse_positive(name, value)?,
                    Flag::TraceFileBytes => {
                        trace_file_bytes = Some(
                            NonZeroU64::new(parse_disk_flag(name, value)?)
                                .expect("positive disk size"),
                        )
                    }
                    Flag::HeadersWindow => windows.headers = parse_flag(name, value)?,
                    Flag::LogsWindow => windows.logs = parse_flag(name, value)?,
                    Flag::BlocksWindow => windows.blocks = parse_flag(name, value)?,
                    Flag::StateWindow => windows.state = parse_flag(name, value)?,
                    Flag::StateEntries => cache.state_entries = parse_positive(name, value)?,
                    Flag::CodeBytes => cache.code_bytes = parse_positive(name, value)?,
                    Flag::ReadSetBytes => cache.read_set_bytes = parse_positive(name, value)?,
                    Flag::DiskLimit => disk_limits.execution = parse_disk_flag(name, value)?,
                    Flag::DiskTotal => disk_limits.total = parse_disk_flag(name, value)?,
                    Flag::DiskWatch => watched.extend(
                        value
                            .split(',')
                            .map(str::trim)
                            .filter(|path| !path.is_empty())
                            .map(PathBuf::from),
                    ),
                    _ => unreachable!("switch and path options are handled above"),
                }
            }
        }
    }
    let beacon = beacon
        .map(|value| {
            Beacon::new(&value, response_bytes).map_err(|_| {
        "--beacon needs an HTTP authority. Use the consensus client's HTTP URL without a path."
    })
        })
        .transpose()?;
    let policy = Policy::resolve(
        mode.unwrap_or_default(),
        proxy,
        address.ip().is_loopback()
            && auth_address.is_none_or(|a| a.ip().is_loopback())
            && beacon.as_ref().is_some_and(Beacon::numeric_loopback),
        peers.is_some(),
        request_trace.is_some()
            || measure_peer_order
            || env::var_os("LITEPULSE_DIAL_JOURNAL").is_some(),
    )?;
    discovery &= !policy.protected();
    if policy.strict() {
        relay = Relay::Off;
    }
    let privacy = policy.status(discovery, relay == Relay::On);
    startup::Runtime {
        public: address,
        public_jwt: http_secret.is_some(),
        public_opt_in: unauthenticated,
        engine: auth_address,
        engine_jwt: jwt_secret.is_some(),
        engine_limit: has_engine_connections,
        engine_opt_in: allow_engine_nonloopback,
        discovery,
        roster: peers.is_some(),
        trace: request_trace.is_some(),
        trace_limit: trace_file_bytes.is_some(),
        beacon_conflict: beacon.as_ref().is_some_and(|beacon| {
            beacon.points_at(address)
                || auth_address.is_some_and(|address| beacon.points_at(address))
        }),
    }
    .validate()?;
    // Fix the network before anything reads it.
    network.select().map_err(|current| {
        format!(
            "--network cannot replace {} in this process. Restart with the desired network.",
            current.params().name
        )
    })?;
    let engine = auth_address
        .zip(jwt_secret)
        .map(|(address, path)| {
            Ok::<_, Box<dyn Error>>((
                address,
                read_secret("--authrpc.jwtsecret", path)?,
                engine_connections,
            ))
        })
        .transpose()?;
    let token = http_secret
        .map(|path| read_secret("--http.jwtsecret", path))
        .transpose()?;
    let access = Access::new(hosts, origins, token);
    if measure_peer_order && (request_trace.is_none() || beacon.is_none()) {
        return Err("--measure-peer-order requires --trace-requests and --beacon".into());
    }
    let cache = beacon.as_ref().map(|_| cache);
    let source = beacon
        .map(|beacon| {
            let window = HeaderWindow::with_authority(windows, authority)?
                .with_byte_cap(header_bytes)
                .map_err(|error| format!("--headers.cache-bytes cannot hold the header index ({error}). Increase the budget."))?;
            let disk_limit = disk_limits.execution;
            let data_owner = startup::claim_directory(&datadir, network)?;
            let disk = Arc::new(DiskGuard::new(datadir.clone(), watched, disk_limits)
                .map_err(|error| format!("Cannot check --datadir or --disk.watch ({error}). Verify the directory paths and disk limits."))?);
            let (peers, managed) = PeerPool::managed_with_policy(peers.as_deref(), datadir, discovery, Arc::clone(&disk),policy)
                .map_err(|error| format!("Cannot initialize execution peers ({error}). Check --peers and --datadir."))?;
            let peer_discovery_memory = managed
                .retention_usage()
                .ok_or_else(retention_overflow)?
                .cap;
            Ok::<_, Box<dyn Error>>((
                Source {
                    follower: Arc::new(Follower::new(beacon, peers, window)),
                    disk,
                    disk_limit,
                    peer_discovery_memory,
                    _data_owner: data_owner,
                },
                managed,
            ))
        })
        .transpose()?;
    Ok(Some(Settings {
        privacy,
        address,
        access,
        relay,
        source,
        engine,
        cache,
        http_connections,
        request_trace,
        trace_file_bytes,
        measure_peer_order,
    }))
}

fn parse_flag<T: FromStr>(name: &str, value: &str) -> Result<T, String> {
    value.parse().map_err(|_| {
        format!("{name} has an invalid value. Run litepulse --help for the accepted format.")
    })
}

fn parse_positive(name: &str, value: &str) -> Result<NonZeroUsize, String> {
    value.parse().map_err(|_| {
        format!("{name} needs a positive whole number. Run litepulse --help for the default.")
    })
}

fn parse_disk_flag(name: &str, value: &str) -> Result<u64, String> {
    disk_size(value).map_err(|_| {
        format!("{name} needs a positive byte size. Use bytes or a disk suffix such as MiB.")
    })
}

fn read_secret(flag: &str, path: PathBuf) -> Result<JwtSecret, String> {
    JwtSecret::read(path).map_err(|error| format!("{flag} could not load a JWT secret ({error}). Use a readable file containing a 32-byte hex key."))
}

fn disk_size(text: &str) -> Result<u64, io::Error> {
    // pulselite/internal/config/config.go:223–247, using IEC and SI units.
    const SCALES: [(&str, u64); 9] = [
        ("TIB", 1 << 40),
        ("GIB", 1 << 30),
        ("MIB", 1 << 20),
        ("KIB", 1 << 10),
        ("TB", 1_000_000_000_000),
        ("GB", 1_000_000_000),
        ("MB", 1_000_000),
        ("KB", 1_000),
        ("B", 1),
    ];
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid nonzero disk size");
    let text = text.trim().to_ascii_uppercase();
    for (unit, scale) in SCALES {
        if let Some(text) = text.strip_suffix(unit) {
            let amount = text.trim().parse::<f64>().map_err(|_| invalid())? * scale as f64;
            if (1.0..u64::MAX as f64).contains(&amount) {
                return Ok(amount as u64);
            }
            return Err(invalid());
        }
    }
    text.parse::<u64>()
        .ok()
        .filter(|value| *value != 0)
        .ok_or_else(invalid)
}

struct Retention {
    ceiling: usize,
    caps: BTreeMap<&'static str, usize>,
    public: Shutdown,
    engine: Option<Shutdown>,
}

impl Retention {
    fn new(
        rpc: &Rpc,
        source: Option<&Source>,
        status: &Status,
        public: Shutdown,
        engine: Option<Shutdown>,
    ) -> io::Result<Self> {
        let mut result = Self {
            ceiling: 0,
            caps: BTreeMap::new(),
            public,
            engine,
        };
        result.caps = result
            .usage(rpc, source, status)?
            .into_iter()
            .map(|(name, value)| (name, value.cap))
            .collect();
        result.ceiling = result
            .caps
            .values()
            .copied()
            .try_fold(0, usize::checked_add)
            .ok_or_else(retention_overflow)?;
        Ok(result)
    }

    fn usage(
        &self,
        rpc: &Rpc,
        source: Option<&Source>,
        status: &Status,
    ) -> io::Result<BTreeMap<&'static str, StoreUsage>> {
        let fixed = |bytes| StoreUsage { bytes, cap: bytes };
        let http = |shutdown: &Shutdown| {
            let usage = shutdown.http_retention().ok_or_else(retention_overflow)?;
            Ok::<_, io::Error>(StoreUsage {
                bytes: usage.retained_bytes_upper,
                cap: usage.cap,
            })
        };
        let mut stores: BTreeMap<_, _> = rpc.retention_usage().collect();
        stores.insert("publicHttp", http(&self.public)?);
        if let Some(engine) = &self.engine {
            stores.insert("engineHttp", http(engine)?);
        }
        if let Some(source) = source {
            if let Some(headers) = source.follower.header_retention() {
                stores.insert("headers", headers);
            }
            stores.insert(
                "sessions",
                source
                    .follower
                    .peers()
                    .retention_usage()
                    .ok_or_else(retention_overflow)?,
            );
            stores.insert("peerDiscovery", fixed(source.peer_discovery_memory));
            let beacon = source.follower.beacon();
            stores.insert(
                "beacon",
                fixed(beacon.retained_bytes().ok_or_else(retention_overflow)?),
            );
            stores.insert("beaconDiagnostic", status.diagnostic_retention(beacon));
            stores.insert(
                "diskConfiguration",
                fixed(
                    source
                        .disk
                        .retained_bytes()
                        .ok_or_else(retention_overflow)?,
                ),
            );
        }
        Ok(stores)
    }

    fn json(&self, rpc: &Rpc, source: Option<&Source>, status: &Status) -> Value {
        let usage = self.usage(rpc, source, status).ok();
        let stores = self
            .caps
            .iter()
            .map(|(&name, &cap)| {
                let bytes = usage
                    .as_ref()
                    .and_then(|usage| usage.get(name))
                    .map(|store| store.bytes);
                (name.to_owned(), json!({"bytes": bytes, "cap": cap}))
            })
            .collect::<serde_json::Map<_, _>>();
        json!({"ceilingBytes": self.ceiling, "stores": stores})
    }
}

fn retention_overflow() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "retained memory ceiling exceeds the platform size",
    )
}

struct Operations {
    privacy: Value,
    retention: Retention,
    status: Status,
    usage: RwLock<Option<DiskUsage>>,
    recovery: Option<Arc<managed_peers::RecoveryControl>>,
}

impl Operations {
    fn poll(&self, source: &Source, shutdown: &Shutdown) -> io::Result<()> {
        let mut last_disk = Instant::now();
        while !shutdown.is_stopping() {
            if last_disk.elapsed() >= disk::POLL_INTERVAL {
                let usage = source.disk.check().map_err(io::Error::other)?;
                *self
                    .usage
                    .write()
                    .map_err(|_| io::Error::other("disk observations unavailable"))? = Some(usage);
                last_disk = Instant::now();
            }
            // The status cadence also services idle devp2p control frames.
            // go-pulse p2p/peer.go:48 pings after 15 seconds and
            // p2p/server.go:57 requires a frame within 30 seconds.
            if let Err(error) = source
                .follower
                .peers()
                .poll_idle(Instant::now() + STATUS_POLL_BUDGET)
                && !shutdown.is_stopping()
            {
                eprintln!("LitePulse peer maintenance: {error}");
            }
            self.status.poll_beacon(source.follower.beacon());
            self.status.poll_state(&source.follower);
            shutdown.wait_timeout(STATUS_POLL_INTERVAL);
        }
        Ok(())
    }

    fn reply(
        &self,
        rpc: &Rpc,
        source: Option<&Source>,
        request: Request<'_>,
    ) -> serde_json::Result<Response> {
        let follower = source.map(|source| source.follower.as_ref());
        let path = request.target.split('?').next().unwrap_or(request.target);
        if dashboard::wants(request.method, path, request.accepts_html) {
            return Ok(dashboard::response());
        }
        if matches!(request.method, "GET" | "HEAD")
            && matches!(path, "/ready" | "/api/status" | "/metrics")
        {
            let mut usage = if path == "/api/status" {
                rpc.status_usage(follower)
            } else {
                rpc.operational_usage(follower)
            };
            if let Some(disk) = self.usage.read().ok().and_then(|usage| *usage) {
                usage.execution_bytes = Some(disk.execution);
                usage.watched_bytes = Some(disk.watched);
            }
            usage.disk_limit = source.map(|source| source.disk_limit);
            let snapshot = self.status.snapshot(follower, usage);
            if path == "/metrics" {
                return Ok(Response {
                    status: "200 OK",
                    body: snapshot.metrics().into_bytes(),
                    headers: vec![(
                        "Content-Type",
                        "text/plain; version=0.0.4; charset=utf-8".into(),
                    )],
                });
            }
            let mut response = if path == "/ready" {
                let mut response = Response::json(serde_json::to_vec(&snapshot.ready_json())?);
                if !snapshot.is_ready() {
                    response.status = "503 Service Unavailable";
                }
                response
            } else {
                let mut status = snapshot.status_json();
                status["privacy"] = self.privacy.clone();
                status["retainedMemory"] = self.retention.json(rpc, source, &self.status);
                if let Some(trace) = rpc.request_trace() {
                    status["requestTrace"] = json!({"dropped": trace.dropped()});
                }
                if let Some(recovery) = &self.recovery {
                    status["conformanceRecovery"] = json!(recovery.state());
                }
                Response::json(serde_json::to_vec(&status)?)
            };
            response.headers.push(("Cache-Control", "no-store".into()));
            return Ok(response);
        }
        let start = Instant::now();
        let track = request.method == "POST";
        let result = rpc.reply(request, follower);
        if track {
            self.status.observe_rpc(start.elapsed());
        }
        result
    }
}

struct Background {
    name: &'static str,
    result: mpsc::Receiver<io::Result<()>>,
    thread: JoinHandle<()>,
}

impl Background {
    fn start(
        name: &'static str,
        task: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        let (send, result) = mpsc::channel();
        let thread = thread::Builder::new().name(name.into()).spawn(move || {
            let _ = send.send(task());
        })?;
        Ok(Self {
            name,
            result,
            thread,
        })
    }

    fn finish(self, deadline: Instant) -> io::Result<()> {
        match self
            .result
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            Ok(result) => {
                self.thread
                    .join()
                    .map_err(|_| io::Error::other(self.name))?;
                result
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                eprintln!("{} reached the shutdown deadline", self.name);
                Ok(())
            }
            Err(error) => Err(io::Error::other(error)),
        }
    }
}

fn report_drain(listener: &str, drain: Drain) {
    if drain.timed_out_workers != 0 {
        eprintln!(
            "{} LitePulse {listener} workers reached the shutdown deadline",
            drain.timed_out_workers
        );
    }
}

fn bind_listener(address: SocketAddr, flag: &str) -> io::Result<TcpListener> {
    TcpListener::bind(address).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("{flag} cannot bind ({error}). Choose an available local address and port."),
        )
    })
}

fn main() {
    if let Err(error) = run() {
        eprintln!("litepulse: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let service_entry = Instant::now();
    if env::args_os()
        .nth(1)
        .is_some_and(|command| command == "service")
    {
        // 0: done or all good; 1: `status` found something not good; 2: refused.
        std::process::exit(match service::main(env::args_os().skip(2)) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("litepulse service: {error}");
                2
            }
        });
    }
    let authority = HeadAuthority::take(Keccak).ok_or("consensus authority already acquired")?;
    let Some(settings) = settings(authority)? else {
        print!("{}", settings::help());
        return Ok(());
    };
    let recovery = match env::var("LITEPULSE_CONFORMANCE_RECOVERY") {
        Err(env::VarError::NotPresent) => None,
        Ok(value)
            if value == "1" && settings.request_trace.is_some() && settings.source.is_some() =>
        {
            Some(Arc::new(managed_peers::RecoveryControl::arm()?))
        }
        _ => {
            return Err(
                "LITEPULSE_CONFORMANCE_RECOVERY=1 requires a request trace and --beacon".into(),
            );
        }
    };
    let server = Server::with_status_reserve(
        bind_listener(settings.address, "--listen")?,
        settings.http_connections,
    )?;
    let engine_connections = settings
        .engine
        .as_ref()
        .map_or(0, |(_, _, count)| count.get());
    let engine_listener = settings
        .engine
        .map(|(address, secret, connections)| {
            Server::with_connection_limit(bind_listener(address, "--authrpc.listen")?, connections)
                .map(|listener| (listener, Engine::new(secret)))
        })
        .transpose()?;
    let trace = settings
        .request_trace
        .map(|path| {
            let connections = settings
                .http_connections
                .get()
                .checked_add(engine_connections)
                .and_then(NonZeroUsize::new)
                .ok_or_else(retention_overflow)?;
            let trace = RequestTrace::for_service(
                path,
                connections,
                settings.trace_file_bytes,
                service_entry,
                settings.source.as_ref().map(|(_, config)| config),
                recovery.is_some(),
            );
            if settings.measure_peer_order {
                trace.with_shadow()
            } else {
                Ok(trace)
            }
        })
        .transpose()?;
    let shutdown = server.shutdown_handle();
    let _signals = shutdown.install_signals()?;
    let rpc = Arc::new(
        match settings.cache {
            Some(cache) => Rpc::with_cache_limits(cache)?,
            None => Rpc::default(),
        }
        .with_relay(settings.relay)
        .with_request_trace(trace),
    );
    let (source, peer_config) = match settings.source {
        Some((source, config)) => {
            if rpc.request_trace().is_some() {
                source.follower.peers().enable_request_trace();
            }
            (Some(Arc::new(source)), Some(config))
        }
        None => (None, None),
    };
    let usage = source
        .as_ref()
        .map(|source| source.disk.check())
        .transpose()?;
    let status = Status::new();
    let retention = Retention::new(
        &rpc,
        source.as_deref(),
        &status,
        shutdown.clone(),
        engine_listener
            .as_ref()
            .map(|(server, _)| server.shutdown_handle()),
    )?;
    let network = Network::selected().params();
    eprintln!(
        "LitePulse following {} (chain ID {})",
        network.name, network.chain_id
    );
    eprintln!(
        "LitePulse retained memory ceiling: {} bytes",
        retention.ceiling
    );
    let operations = Arc::new(Operations {
        privacy: settings.privacy,
        retention,
        status,
        usage: RwLock::new(usage),
        recovery: recovery.clone(),
    });
    let mut jobs = Vec::new();
    if let Some((listener, engine)) = engine_listener {
        let engine_shutdown = listener.shutdown_handle();
        let stop = shutdown.clone();
        jobs.push(Background::start("litepulse-engine-stop", move || {
            engine_shutdown.stop_at(stop.wait());
            Ok(())
        })?);

        let (rpc, source, stop) = (Arc::clone(&rpc), source.clone(), shutdown.clone());
        eprintln!("LitePulse Engine listening on {}", listener.local_addr());
        jobs.push(Background::start("litepulse-engine", move || {
            let result = listener.serve(move |request| {
                let follower = source.as_ref().map(|source| source.follower.as_ref());
                Ok(engine.reply(request, &rpc, follower)?)
            });
            stop.stop();
            result.map(|drain| report_drain("Engine HTTP", drain))
        })?);
    }
    if let (Some(source), Some(peer_config)) = (&source, peer_config) {
        let (follower, stop) = (Arc::clone(&source.follower), shutdown.clone());
        let measurements = rpc.request_trace().map(RequestTrace::measurements);
        jobs.push(Background::start("litepulse-peers", move || {
            let result =
                managed_peers::run(follower, peer_config, stop.clone(), measurements, recovery);
            if result.is_err() {
                stop.stop();
            }
            result
        })?);
        let (operations, source, stop) = (
            Arc::clone(&operations),
            Arc::clone(source),
            shutdown.clone(),
        );
        let follower = Arc::clone(&source.follower);
        jobs.push(Background::start("litepulse-operations", move || {
            let result = operations.poll(&source, &stop);
            if result.is_err() {
                stop.stop();
            }
            result
        })?);
        let (prepare, stop) = (Arc::clone(&rpc), shutdown.clone());
        jobs.push(Background::start("litepulse-head", move || {
            follower
                .run_until(&stop, |follower| prepare.prepare(follower))
                .map_err(|error| io::Error::other(error.to_string()))
        })?);
    }
    eprintln!("LitePulse listening on {}", server.local_addr());
    let connection_source = source.clone();
    let access = settings.access;
    let connection_rpc = Arc::clone(&rpc);
    let outcome = server.serve(move |request| {
        access.respond(request, |request| {
            Ok(operations.reply(&connection_rpc, connection_source.as_deref(), request)?)
        })
    });
    let deadline = shutdown.stop();
    if let Some(source) = source
        && let Err(error) = source.follower.peers().shutdown(deadline)
    {
        eprintln!("LitePulse peer shutdown: {error}");
    }
    let mut background = Ok(());
    for job in jobs {
        background = background.and(job.finish(deadline));
    }
    if let Ok(rpc) = Arc::try_unwrap(rpc) {
        rpc.finish_request_trace(deadline);
    }
    background?;
    report_drain("public HTTP", outcome?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::disk_size;

    #[test]
    fn accepts_upstream_size_units_and_refuses_zero_or_overflow() {
        assert_eq!(disk_size("3GiB").unwrap(), 3 << 30);
        assert_eq!(disk_size("8 GB").unwrap(), 8_000_000_000);
        assert_eq!(disk_size("0.5 KiB").unwrap(), 512);
        assert_eq!(disk_size("0007").unwrap(), 7);
        for input in ["NaN TB", "1e100 GB", "-1 KiB", "0", "0.1B", "bogus"] {
            assert!(disk_size(input).is_err(), "{input}");
        }
    }
}
