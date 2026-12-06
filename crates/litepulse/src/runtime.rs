//! Blocking HTTP listener and bounded service shutdown.

use std::{
    collections::HashMap,
    error::Error,
    io,
    net::{
        IpAddr, Ipv4Addr, Ipv6Addr, Shutdown as SocketShutdown, SocketAddr, TcpListener, TcpStream,
    },
    num::NonZeroUsize,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use signal_hook::{
    consts::signal::{SIGINT, SIGTERM},
    iterator::{Handle, Signals},
};

use crate::serve::{self, Request, RequestPhase, Response};

// The incumbent shares this grace period across its HTTP listeners in
// pulselite/cmd/pulselite/main.go:442–447.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

// One dedicated slot lets a status poll finish while all RPC slots are waiting.
const STATUS_CONNECTIONS: usize = 1;
// The normal direct HTTP connection group has six slots in Chromium's
// net/socket/client_socket_pool_manager.cc and Firefox's modules/libpref/init/all.js.
// Both sources checked 2026-12-05.
// Offline on x86-64 Threadripper 1950X, 2026-12-06: 56 bytes of registry and a 28,728-byte total ceiling.
// cargo test --locked --workspace --lib measure_offline_limits_connections -- --ignored --nocapture
// Environment: bench/LIMITS.md.
pub const DEFAULT_HTTP_CONNECTIONS: NonZeroUsize = NonZeroUsize::new(6).unwrap();

// After an accept or connection-registration error, such as running out of
// file descriptors, wait as Go's `net/http` server does in `Server.Serve`
// (Go 1.24 net/http/server.go:3420–3451; the Go service listens through
// `http.Server.Serve`, pulselite/cmd/pulselite/main.go:106): 5 ms after the
// first error, doubling on each further error, at most 1 s, and back to the
// start after a successful accept. A short wait lets callers in the listen
// queue in as soon as a descriptor is free.
const ACCEPT_RETRY_FIRST: Duration = Duration::from_millis(5);
const ACCEPT_RETRY_MAX: Duration = Duration::from_secs(1);

/// The wait after another accept error, given the wait after the previous one.
fn next_accept_retry(previous: Option<Duration>) -> Duration {
    previous.map_or(ACCEPT_RETRY_FIRST, |delay| {
        delay.saturating_mul(2).min(ACCEPT_RETRY_MAX)
    })
}

#[derive(Clone)]
pub struct Shutdown {
    shared: Arc<Shared>,
}

struct Shared {
    address: SocketAddr,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    deadline: Option<Instant>,
    next_id: u64,
    connections: Connections,
}

struct Connection {
    socket: TcpStream,
    active: bool,
}

#[derive(Clone, Copy)]
enum ConnectionId {
    Dynamic(u64),
    Slot(usize),
}

enum Admission {
    Accepted(Lease),
    Full,
    Stopping,
}

enum Connections {
    Dynamic(HashMap<u64, Connection>),
    Bounded {
        slots: Box<[Option<Connection>]>,
        status_slot: Option<usize>,
    },
}

impl Default for Connections {
    fn default() -> Self {
        Self::Dynamic(HashMap::new())
    }
}

impl Connections {
    fn bounded(limit: NonZeroUsize, reserve_status: bool) -> io::Result<Self> {
        let overflow =
            || io::Error::new(io::ErrorKind::InvalidInput, "HTTP retained bytes overflow");
        let slots = limit
            .get()
            .checked_add(if reserve_status {
                STATUS_CONNECTIONS
            } else {
                0
            })
            .ok_or_else(overflow)?;
        (size_of::<Option<Connection>>() + serve::HTTP_READ_BUFFER_BYTES)
            .checked_mul(slots)
            .ok_or_else(overflow)?;
        let mut allocated = Vec::new();
        allocated
            .try_reserve_exact(slots)
            .map_err(io::Error::other)?;
        allocated.resize_with(slots, || None);
        Ok(Self::Bounded {
            slots: allocated.into_boxed_slice(),
            status_slot: reserve_status.then_some(limit.get()),
        })
    }

    fn iter(&self) -> impl Iterator<Item = &Connection> {
        let (dynamic, bounded) = match self {
            Self::Dynamic(connections) => (Some(connections.values()), None),
            Self::Bounded { slots, .. } => (None, Some(slots.iter().flatten())),
        };
        dynamic
            .into_iter()
            .flatten()
            .chain(bounded.into_iter().flatten())
    }

    fn len(&self) -> usize {
        match self {
            Self::Dynamic(connections) => connections.len(),
            Self::Bounded { .. } => self.iter().count(),
        }
    }

    fn get_mut(&mut self, id: ConnectionId) -> Option<&mut Connection> {
        match (self, id) {
            (Self::Dynamic(connections), ConnectionId::Dynamic(id)) => connections.get_mut(&id),
            (Self::Bounded { slots, .. }, ConnectionId::Slot(index)) => {
                slots.get_mut(index)?.as_mut()
            }
            _ => None,
        }
    }

    fn remove(&mut self, id: ConnectionId) {
        match (self, id) {
            (Self::Dynamic(connections), ConnectionId::Dynamic(id)) => {
                connections.remove(&id);
            }
            (Self::Bounded { slots, .. }, ConnectionId::Slot(index)) => slots[index] = None,
            _ => {}
        }
    }
}

/// Controlled requested backing for the fixed registry and idle HTTP read buffers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpRetention {
    pub connections: usize,
    pub connection_cap: usize,
    pub registry_bytes: usize,
    pub read_buffer_bytes_per_connection: usize,
    pub retained_bytes_upper: usize,
    pub cap: usize,
}

impl Shutdown {
    pub fn http_retention(&self) -> Option<HttpRetention> {
        let state = self.state();
        let Connections::Bounded { slots, .. } = &state.connections else {
            return None;
        };
        let connections = state.connections.len();
        let connection_cap = slots.len();
        let registry_bytes = size_of_val(slots.as_ref());
        let read_buffer_bytes_per_connection = serve::HTTP_READ_BUFFER_BYTES;
        let retained_bytes_upper = registry_bytes + connections * read_buffer_bytes_per_connection;
        let cap = registry_bytes + connection_cap * read_buffer_bytes_per_connection;
        Some(HttpRetention {
            connections,
            connection_cap,
            registry_bytes,
            read_buffer_bytes_per_connection,
            retained_bytes_upper,
            cap,
        })
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.state().deadline
    }

    pub fn is_stopping(&self) -> bool {
        self.deadline().is_some()
    }

    pub fn wait(&self) -> Instant {
        let mut state = self.state();
        loop {
            if let Some(deadline) = state.deadline {
                return deadline;
            }
            state = self
                .shared
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Wait up to the given interval, returning true when shutdown begins.
    pub fn wait_timeout(&self, duration: Duration) -> bool {
        let (state, _) = self
            .shared
            .changed
            .wait_timeout_while(self.state(), duration, |state| state.deadline.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        state.deadline.is_some()
    }

    /// Ask the listener to stop accepting and return its fixed drain deadline.
    pub fn stop(&self) -> Instant {
        self.stop_at(grace_deadline())
    }

    /// Stop a companion listener using the same deadline as the primary one.
    pub fn stop_at(&self, deadline: Instant) -> Instant {
        let (deadline, first) = self.begin_stop(deadline);
        if first {
            // A local connection wakes blocking accept without a poll interval.
            // connect_timeout needs a positive duration even if the deadline has elapsed.
            let wake_budget = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_nanos(1));
            let wake =
                TcpStream::connect_timeout(&wakeup_address(self.shared.address), wake_budget);
            if let Err(error) = wake
                && error.kind() != io::ErrorKind::ConnectionRefused
            {
                eprintln!("LitePulse HTTP shutdown wakeup: {error}");
            }
        }
        deadline
    }

    /// Route SIGINT and SIGTERM to the same stop path as in-process shutdown.
    /// The standard library does not provide registration for process signals.
    pub fn install_signals(&self) -> io::Result<SignalMonitor> {
        let mut signals = Signals::new([SIGINT, SIGTERM])?;
        let handle = signals.handle();
        let shutdown = self.clone();
        let worker = thread::Builder::new()
            .name("litepulse-signals".to_owned())
            .spawn(move || {
                if signals.forever().next().is_some() {
                    shutdown.stop();
                }
            })?;
        Ok(SignalMonitor {
            handle,
            worker: Some(worker),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn begin_stop(&self, deadline: Instant) -> (Instant, bool) {
        let mut state = self.state();
        if let Some(deadline) = state.deadline {
            return (deadline, false);
        }
        state.deadline = Some(deadline);
        for connection in state
            .connections
            .iter()
            .filter(|connection| !connection.active)
        {
            let _ = connection.socket.shutdown(SocketShutdown::Both);
        }
        self.shared.changed.notify_all();
        (deadline, true)
    }

    fn admit(&self, socket: &TcpStream) -> io::Result<Admission> {
        let mut state = self.state();
        if state.deadline.is_some() {
            return Ok(Admission::Stopping);
        }
        let next_id = state.next_id;
        let (id, status_only) = match &mut state.connections {
            Connections::Dynamic(connections) => {
                let following_id = next_id
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("HTTP connection identity exhausted"))?;
                connections.insert(
                    next_id,
                    Connection {
                        socket: socket.try_clone()?,
                        active: false,
                    },
                );
                state.next_id = following_id;
                (ConnectionId::Dynamic(next_id), false)
            }
            Connections::Bounded { slots, status_slot } => {
                let Some(index) = slots.iter().position(Option::is_none) else {
                    return Ok(Admission::Full);
                };
                slots[index] = Some(Connection {
                    socket: socket.try_clone()?,
                    active: false,
                });
                (ConnectionId::Slot(index), *status_slot == Some(index))
            }
        };
        Ok(Admission::Accepted(Lease {
            shutdown: self.clone(),
            id,
            status_only,
        }))
    }

    fn drain(&self, deadline: Instant) -> Drain {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let (state, _) = self
            .shared
            .changed
            .wait_timeout_while(self.state(), remaining, |state| {
                state.connections.len() != 0
            })
            .unwrap_or_else(PoisonError::into_inner);
        for connection in state.connections.iter() {
            let _ = connection.socket.shutdown(SocketShutdown::Both);
        }
        Drain {
            timed_out_workers: state.connections.len(),
        }
    }
}

fn grace_deadline() -> Instant {
    let now = Instant::now();
    now.checked_add(SHUTDOWN_GRACE).unwrap_or(now)
}

fn wakeup_address(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::from((Ipv4Addr::LOCALHOST, address.port()))
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::from((Ipv6Addr::LOCALHOST, address.port()))
        }
        _ => address,
    }
}

/// Keep this monitor alive while the application is accepting process signals.
pub struct SignalMonitor {
    handle: Handle,
    worker: Option<JoinHandle<()>>,
}

impl Drop for SignalMonitor {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct Lease {
    shutdown: Shutdown,
    id: ConnectionId,
    status_only: bool,
}

pub(crate) fn status_slot_allows(phase: &RequestPhase<'_>) -> bool {
    match phase {
        RequestPhase::Headers {
            method,
            target,
            accepts_html,
            has_body,
        } => {
            let path = target.split('?').next().unwrap_or(target);
            !has_body
                && (crate::dashboard::wants(method, path, *accepts_html)
                    || (matches!(*method, "GET" | "HEAD")
                        && matches!(path, "/ready" | "/api/status" | "/metrics")))
        }
        // The reserve is returned after one response, even with HTTP keep-alive.
        RequestPhase::Response => false,
        RequestPhase::Begin | RequestPhase::Idle => true,
    }
}

impl Lease {
    fn transition(&self, phase: RequestPhase<'_>) -> bool {
        if self.status_only && !status_slot_allows(&phase) {
            return false;
        }
        if matches!(phase, RequestPhase::Headers { .. }) {
            return true;
        }
        let mut state = self.shutdown.state();
        if state.deadline.is_some() {
            return false;
        }
        let Some(connection) = state.connections.get_mut(self.id) else {
            return false;
        };
        connection.active = !matches!(phase, RequestPhase::Idle);
        true
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.shutdown.state().connections.remove(self.id);
        self.shutdown.shared.changed.notify_all();
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Drain {
    /// Workers still running after their sockets were closed at the deadline.
    pub timed_out_workers: usize,
}

pub struct Server {
    listener: TcpListener,
    shutdown: Shutdown,
}

impl Server {
    pub fn new(listener: TcpListener) -> io::Result<Self> {
        Self::with_connections(listener, Connections::default())
    }

    pub fn with_connection_limit(listener: TcpListener, limit: NonZeroUsize) -> io::Result<Self> {
        Self::with_connections(listener, Connections::bounded(limit, false)?)
    }

    /// Bound the RPC connections and keep an additional connection for status requests.
    pub fn with_status_reserve(listener: TcpListener, limit: NonZeroUsize) -> io::Result<Self> {
        Self::with_connections(listener, Connections::bounded(limit, true)?)
    }

    fn with_connections(listener: TcpListener, connections: Connections) -> io::Result<Self> {
        let address = listener.local_addr()?;
        listener.set_nonblocking(false)?;
        let shutdown = Shutdown {
            shared: Arc::new(Shared {
                address,
                state: Mutex::new(State {
                    connections,
                    ..State::default()
                }),
                changed: Condvar::new(),
            }),
        };
        Ok(Self { listener, shutdown })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.shutdown.shared.address
    }

    pub fn shutdown_handle(&self) -> Shutdown {
        self.shutdown.clone()
    }

    pub fn serve(
        self,
        handler: impl Fn(Request<'_>) -> Result<Response, Box<dyn Error>> + Send + Sync + 'static,
    ) -> io::Result<Drain> {
        let Self { listener, shutdown } = self;
        let handler = Arc::new(handler);
        let mut retry = None;
        let accepted = loop {
            if shutdown.is_stopping() {
                break Ok(());
            }
            let (stream, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    eprintln!("LitePulse HTTP accept: {error}");
                    let delay = next_accept_retry(retry);
                    retry = Some(delay);
                    shutdown.wait_timeout(delay);
                    continue;
                }
            };
            retry = None;
            let lease = match shutdown.admit(&stream) {
                Ok(Admission::Accepted(lease)) => lease,
                Ok(Admission::Stopping) => break Ok(()),
                Ok(Admission::Full) => continue,
                Err(error) => {
                    eprintln!("LitePulse HTTP connection registration: {error}");
                    drop(stream);
                    let delay = next_accept_retry(retry);
                    retry = Some(delay);
                    shutdown.wait_timeout(delay);
                    continue;
                }
            };
            let handler = Arc::clone(&handler);
            if let Err(error) = thread::Builder::new()
                .name("litepulse-http".to_owned())
                .spawn(move || {
                    let _ = serve::connection_with_lifecycle(
                        stream,
                        |phase| lease.transition(phase),
                        |request| handler(request),
                    );
                })
            {
                eprintln!("LitePulse HTTP worker: {error}");
            }
        };
        drop(listener);
        let (deadline, _) = shutdown.begin_stop(grace_deadline());
        let drained = shutdown.drain(deadline);
        accepted.map(|()| drained)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        sync::mpsc,
    };

    use super::*;

    fn listener() -> TcpListener {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
    }

    #[test]
    #[ignore = "offline accounting run for each connection registry"]
    fn measure_offline_limits_connections() {
        let engine = std::env::var("LP_LIMITS_ENGINE_CONNECTIONS")
            .unwrap()
            .parse()
            .unwrap();
        let configurations = [
            ("public", DEFAULT_HTTP_CONNECTIONS, true),
            ("engine", engine, false),
        ];
        for (kind, cap, reserved_status) in configurations {
            let connections = Connections::bounded(cap, reserved_status).unwrap();
            let shutdown = Shutdown {
                shared: Arc::new(Shared {
                    address: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                    state: Mutex::new(State {
                        connections,
                        ..State::default()
                    }),
                    changed: Condvar::new(),
                }),
            };
            let usage = shutdown.http_retention().unwrap();
            assert_eq!(
                usage.connection_cap,
                cap.get()
                    + if reserved_status {
                        STATUS_CONNECTIONS
                    } else {
                        0
                    }
            );
            assert_eq!(usage.connections, 0);
            println!(
                "{kind} slots={} registry_bytes={} read_buffer_per_connection={} ceiling_bytes={}",
                usage.connection_cap,
                usage.registry_bytes,
                usage.read_buffer_bytes_per_connection,
                usage.cap
            );
        }
    }

    #[test]
    fn accept_errors_back_off_as_the_go_server_does() {
        let mut delay = None;
        let mut waits = Vec::new();
        for _ in 0..10 {
            let next = next_accept_retry(delay);
            waits.push(next.as_millis());
            delay = Some(next);
        }
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000]);
        assert_eq!(next_accept_retry(None), ACCEPT_RETRY_FIRST);
    }

    fn connect(server: &Server) -> TcpStream {
        let client = TcpStream::connect_timeout(&server.local_addr(), SHUTDOWN_GRACE).unwrap();
        client.set_read_timeout(Some(SHUTDOWN_GRACE)).unwrap();
        client
    }

    fn assert_closed(stream: &mut TcpStream) {
        match stream.read(&mut [0]) {
            Ok(0) => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            result => panic!("expected closed socket, got {result:?}"),
        }
    }

    #[test]
    fn bounded_listener_releases_capacity_after_refusal_and_recovers() {
        let cap = NonZeroUsize::MIN;
        let server = Server::with_connection_limit(listener(), cap).unwrap();
        let shutdown = server.shutdown_handle();
        let address = server.local_addr();
        let mut first = connect(&server);
        let (entered, entered_rx) = mpsc::channel();
        let (release, release_rx) = mpsc::channel();
        let release_gate = Mutex::new(Some(release_rx));
        let worker = thread::spawn(move || {
            server.serve(move |_| {
                let gate = release_gate.lock().expect("test gate").take();
                if let Some(gate) = gate {
                    entered.send(())?;
                    gate.recv_timeout(SHUTDOWN_GRACE)?;
                }
                Ok(Response::json(b"ok".to_vec()))
            })
        });
        let request = b"GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        first.write_all(request).unwrap();
        entered_rx.recv_timeout(SHUTDOWN_GRACE).unwrap();
        let full = shutdown.http_retention().unwrap();
        assert_eq!(full.connections, cap.get());
        assert_eq!(full.retained_bytes_upper, full.cap);

        let mut excess = TcpStream::connect_timeout(&address, SHUTDOWN_GRACE).unwrap();
        excess.set_read_timeout(Some(SHUTDOWN_GRACE)).unwrap();
        assert_closed(&mut excess);
        assert_eq!(shutdown.http_retention(), Some(full));

        release.send(()).unwrap();
        let mut response = String::new();
        first.read_to_string(&mut response).unwrap();
        assert!(response.ends_with("ok"));
        let (state, _) = shutdown
            .shared
            .changed
            .wait_timeout_while(shutdown.state(), SHUTDOWN_GRACE, |state| {
                state.connections.len() != 0
            })
            .unwrap_or_else(PoisonError::into_inner);
        assert_eq!(state.connections.len(), 0);
        drop(state);

        let mut third = TcpStream::connect_timeout(&address, SHUTDOWN_GRACE).unwrap();
        third.set_read_timeout(Some(SHUTDOWN_GRACE)).unwrap();
        third.write_all(request).unwrap();
        let mut response = String::new();
        third.read_to_string(&mut response).unwrap();
        assert!(response.ends_with("ok"));
        shutdown.stop();
        assert_eq!(worker.join().unwrap().unwrap().timed_out_workers, 0);
        let drained = shutdown.http_retention().unwrap();
        assert_eq!(drained.connections, 0);
        assert_eq!(drained.retained_bytes_upper, drained.registry_bytes);
    }

    #[test]
    fn connection_ceiling_overflow_refuses_before_allocating_slots() {
        let invalid = NonZeroUsize::new(usize::MAX).unwrap();
        for reserve_status in [false, true] {
            let error = Connections::bounded(invalid, reserve_status).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        assert!("0".parse::<NonZeroUsize>().is_err());
        let Connections::Bounded { slots, status_slot } =
            Connections::bounded(NonZeroUsize::MIN, false).unwrap()
        else {
            panic!("Engine listener must have a bounded registry");
        };
        assert_eq!(slots.len(), 1);
        assert!(status_slot.is_none());
    }

    #[test]
    fn default_rpc_load_leaves_status_responsive() {
        // The comparison's loopback transport allowance bounds a prompt response.
        const STATUS_DEADLINE: Duration = Duration::from_secs(1);
        let cap = DEFAULT_HTTP_CONNECTIONS;
        let server = Server::with_status_reserve(listener(), cap).unwrap();
        let shutdown = server.shutdown_handle();
        let address = server.local_addr();
        let mut calls: Vec<_> = (0..cap.get()).map(|_| connect(&server)).collect();
        let (entered, entered_rx) = mpsc::channel();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_gate = Arc::clone(&gate);
        let worker = thread::spawn(move || {
            server.serve(move |request| {
                if request.method == "POST" {
                    entered.send(())?;
                    let (released, changed) = &*worker_gate;
                    let _ = changed
                        .wait_timeout_while(released.lock().unwrap(), SHUTDOWN_GRACE, |released| {
                            !*released
                        })
                        .unwrap();
                }
                Ok(Response::json(b"{}".to_vec()))
            })
        });
        for call in &mut calls {
            call.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]").unwrap();
        }
        for _ in &calls {
            entered_rx.recv_timeout(SHUTDOWN_GRACE).unwrap();
        }
        let full = shutdown.http_retention().unwrap();
        assert_eq!(full.connections, cap.get());
        assert_eq!(full.connection_cap, cap.get() + STATUS_CONNECTIONS);
        let answers = ["/ready", "/api/status", "/metrics", "/dashboard"].map(|path| {
            let mut client = TcpStream::connect_timeout(&address, STATUS_DEADLINE)?;
            client.set_read_timeout(Some(STATUS_DEADLINE))?;
            write!(client, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
            let mut answer = String::new();
            client.read_to_string(&mut answer)?;
            Ok::<_, io::Error>(answer)
        });
        let (released, changed) = &*gate;
        *released.lock().unwrap() = true;
        changed.notify_all();
        shutdown.stop();
        assert_eq!(worker.join().unwrap().unwrap().timed_out_workers, 0);
        for answer in answers {
            assert!(answer.unwrap().starts_with("HTTP/1.1 200 OK\r\n"));
        }
    }

    #[test]
    fn shutdown_is_idempotent_and_keeps_one_deadline() {
        let server = Server::new(listener()).unwrap();
        let shutdown = server.shutdown_handle();
        let worker = thread::spawn(move || server.serve(|_| panic!("unexpected request")));
        assert!(!shutdown.wait_timeout(Duration::ZERO));
        let deadline = shutdown.stop();
        assert!(shutdown.wait_timeout(Duration::ZERO));
        assert_eq!(shutdown.wait(), deadline);
        assert_eq!(shutdown.stop(), deadline);
        assert_eq!(
            worker.join().unwrap().unwrap(),
            Drain {
                timed_out_workers: 0
            }
        );
    }

    #[test]
    fn shutdown_drains_the_admitted_request_and_closes_idle_connections() {
        let server = Server::new(listener()).unwrap();
        let shutdown = server.shutdown_handle();
        let mut idle = connect(&server);
        let mut active = connect(&server);
        let (entered, entered_rx) = mpsc::channel();
        let (release, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let worker = thread::spawn(move || {
            server.serve(move |_| {
                entered.send(())?;
                release_rx
                    .lock()
                    .map_err(|_| "fixture gate poisoned")?
                    .recv_timeout(SHUTDOWN_GRACE)?;
                Ok(Response {
                    status: "200 OK",
                    body: b"ready".to_vec(),
                    headers: vec![("content-type", "text/plain".to_owned())],
                })
            })
        });
        active.write_all(b"GET /ready HTTP/1.1\r\nHost: localhost\r\n\r\nGET /ready HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        entered_rx.recv_timeout(SHUTDOWN_GRACE).unwrap();
        shutdown.stop();
        assert_closed(&mut idle);
        release.send(()).unwrap();

        let mut response = String::new();
        match active.read_to_string(&mut response) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Err(error) => panic!("reading the admitted response: {error}"),
        }
        assert_eq!(response.matches("HTTP/1.1 200 OK").count(), 1);
        assert!(response.contains("\r\nConnection: close\r\n"));
        assert_eq!(
            response
                .to_ascii_lowercase()
                .matches("\r\ncontent-type:")
                .count(),
            1
        );
        assert!(response.contains("\r\ncontent-type: text/plain\r\n"));
        assert!(response.ends_with("\r\n\r\nready"));
        assert_eq!(
            worker.join().unwrap().unwrap(),
            Drain {
                timed_out_workers: 0
            }
        );
        assert!(entered_rx.try_recv().is_err());
    }

    #[test]
    fn expired_drain_closes_a_socket_even_when_the_worker_still_owns_it() {
        let server = Server::new(listener()).unwrap();
        let mut client = connect(&server);
        let (socket, _) = server.listener.accept().unwrap();
        let shutdown = server.shutdown_handle();
        let Admission::Accepted(lease) = shutdown.admit(&socket).unwrap() else {
            panic!("unbounded fixture should admit the socket");
        };
        assert!(lease.transition(RequestPhase::Begin));
        shutdown.begin_stop(grace_deadline());
        assert_eq!(
            shutdown.drain(Instant::now()),
            Drain {
                timed_out_workers: 1
            }
        );
        assert_closed(&mut client);
        drop(lease);
        assert_eq!(
            shutdown.drain(Instant::now()),
            Drain {
                timed_out_workers: 0
            }
        );
    }
}
