#![forbid(unsafe_code)]

use std::{
    env,
    error::Error,
    io,
    net::{SocketAddr, TcpListener},
    num::NonZeroUsize,
    path::PathBuf,
    sync::{Arc, RwLock, mpsc},
    thread::{self, JoinHandle},
    time::Instant,
};

use litepulse_verify::consensus::HeadAuthority;

use litepulse::{
    Rpc, dashboard,
    disk::{self, DiskGuard, DiskLimits, DiskUsage},
    engine::Engine,
    follow::Follower,
    head::{Beacon, HeaderWindow, WindowConfig},
    jwt::JwtSecret,
    peers::PeerPool,
    read::Keccak,
    runtime::{Drain, Server, Shutdown},
    serve::{Request, Response},
    status::{STATUS_POLL_BUDGET, STATUS_POLL_INTERVAL, Status},
};

const USAGE: &str = "usage: litepulse --listen <IP:PORT> \
    [--beacon <URL> --beacon.max-response-bytes <BYTES> --peers <FILE> --datadir <DIRECTORY>] \
    [--headers.window <BLOCKS>] [--logs.window <BLOCKS>] \
    [--blocks.window <BLOCKS>] [--state.window <BLOCKS>] \
    [--state.cache-entries <COUNT> --state.code-cache-bytes <BYTES>] \
    [--exec.read-set-bytes <BYTES>] \
    [--disk.limit <SIZE>] [--disk.total-limit <SIZE>] [--disk.watch <DIRECTORIES>] \
    [--authrpc.listen <IP:PORT> --authrpc.jwtsecret <FILE>]";

struct Settings {
    address: SocketAddr,
    source: Option<Source>,
    engine: Option<(SocketAddr, JwtSecret)>,
    state_cache: Option<(NonZeroUsize, NonZeroUsize, NonZeroUsize)>,
}

struct Source {
    follower: Arc<Follower>,
    disk: Arc<DiskGuard>,
    disk_limit: u64,
}

fn settings(authority: HeadAuthority<Keccak>) -> Result<Option<Settings>, Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let mut address = None;
    let mut beacon = None;
    let mut response_bytes = None::<NonZeroUsize>;
    let mut peers = None::<PathBuf>;
    let mut datadir = None::<PathBuf>;
    let mut auth_address = None::<SocketAddr>;
    let mut jwt_secret = None::<PathBuf>;
    let mut windows = WindowConfig::default();
    let mut state_entries = None;
    let mut code_bytes = None;
    let mut read_set_bytes = None;
    let mut disk_limits = DiskLimits::default();
    let mut watched = Vec::new();
    while let Some(flag) = args.next() {
        let flag = flag.to_str().ok_or(USAGE)?;
        if flag == "--help" || flag == "-h" {
            return Ok(None);
        }
        let value = args.next().ok_or(USAGE)?;
        match flag {
            "--peers" => peers = Some(value.into()),
            "--datadir" => datadir = Some(value.into()),
            "--authrpc.jwtsecret" => jwt_secret = Some(value.into()),
            flag => {
                let value = value.to_str().ok_or(USAGE)?;
                match flag {
                    "--listen" => address = Some(value.parse()?),
                    "--authrpc.listen" => auth_address = Some(value.parse()?),
                    "--beacon" => beacon = Some(value.to_owned()),
                    "--beacon.max-response-bytes" => response_bytes = Some(value.parse()?),
                    "--headers.window" => windows.headers = value.parse()?,
                    "--logs.window" => windows.logs = value.parse()?,
                    "--blocks.window" => windows.blocks = value.parse()?,
                    "--state.window" => windows.state = value.parse()?,
                    "--state.cache-entries" => state_entries = Some(value.parse()?),
                    "--state.code-cache-bytes" => code_bytes = Some(value.parse()?),
                    "--exec.read-set-bytes" => read_set_bytes = Some(value.parse()?),
                    "--disk.limit" => disk_limits.execution = disk_size(value)?,
                    "--disk.total-limit" => disk_limits.total = disk_size(value)?,
                    "--disk.watch" => watched.extend(
                        value
                            .split(',')
                            .map(str::trim)
                            .filter(|path| !path.is_empty())
                            .map(PathBuf::from),
                    ),
                    _ => return Err(USAGE.into()),
                }
            }
        }
    }
    let address = address.ok_or(USAGE)?;
    let engine = match (auth_address, jwt_secret) {
        (None, None) => None,
        (Some(address), Some(path)) => Some((address, JwtSecret::read(path)?)),
        _ => return Err(USAGE.into()),
    };
    let state_cache = match (state_entries, code_bytes, read_set_bytes) {
        (Some(entries), Some(bytes), Some(read_sets)) => Some((entries, bytes, read_sets)),
        (None, None, None) if beacon.is_none() => None,
        _ => {
            return Err(
                "set --state.cache-entries, --state.code-cache-bytes and --exec.read-set-bytes"
                    .into(),
            );
        }
    };
    let source = match (beacon, response_bytes, peers, datadir) {
        (None, None, None, None) => None,
        (Some(beacon), Some(response_bytes), Some(peers), Some(datadir)) => {
            let beacon = Beacon::new(&beacon, response_bytes)?;
            let window = HeaderWindow::with_authority(windows, authority)?;
            let disk_limit = disk_limits.execution;
            let disk = Arc::new(DiskGuard::new(datadir.clone(), watched, disk_limits)?);
            std::fs::create_dir_all(&datadir)?;
            let peers = PeerPool::with_disk_guard(
                peers,
                datadir.join("nodekey"),
                Some(&datadir.join("p2p/good-peers.txt")),
                Arc::clone(&disk),
            )?;
            Some(Source {
                follower: Arc::new(Follower::new(beacon, peers, window)),
                disk,
                disk_limit,
            })
        }
        _ => return Err(USAGE.into()),
    };
    Ok(Some(Settings {
        address,
        source,
        engine,
        state_cache,
    }))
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

struct Operations {
    status: Status,
    usage: RwLock<Option<DiskUsage>>,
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
            let mut usage = rpc.operational_usage(follower);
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
                Response::json(serde_json::to_vec(&snapshot.status_json())?)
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

fn main() -> Result<(), Box<dyn Error>> {
    let authority = HeadAuthority::take(Keccak).ok_or("consensus authority already acquired")?;
    let Some(settings) = settings(authority)? else {
        println!("{USAGE}");
        return Ok(());
    };
    let server = Server::new(TcpListener::bind(settings.address)?)?;
    let engine_listener = settings
        .engine
        .map(|(address, secret)| {
            Server::new(TcpListener::bind(address)?).map(|listener| (listener, Engine::new(secret)))
        })
        .transpose()?;
    let shutdown = server.shutdown_handle();
    let _signals = shutdown.install_signals()?;
    let rpc = Arc::new(match settings.state_cache {
        Some((entries, code_bytes, read_sets)) => Rpc::with_state(entries, code_bytes, read_sets)?,
        None => Rpc::default(),
    });
    let source = settings.source.map(Arc::new);
    let usage = source
        .as_ref()
        .map(|source| source.disk.check())
        .transpose()?;
    let operations = Arc::new(Operations {
        status: Status::new(),
        usage: RwLock::new(usage),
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
    if let Some(source) = &source {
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
    let outcome = server
        .serve(move |request| Ok(operations.reply(&rpc, connection_source.as_deref(), request)?));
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
