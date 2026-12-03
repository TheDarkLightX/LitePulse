//! Blocking HTTP listener and bounded service shutdown.

use std::{
    collections::HashMap,
    error::Error,
    io,
    net::{
        IpAddr, Ipv4Addr, Ipv6Addr, Shutdown as SocketShutdown, SocketAddr, TcpListener, TcpStream,
    },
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
    connections: HashMap<u64, Connection>,
}

struct Connection {
    socket: TcpStream,
    active: bool,
}

impl Shutdown {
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
            .values()
            .filter(|connection| !connection.active)
        {
            let _ = connection.socket.shutdown(SocketShutdown::Both);
        }
        self.shared.changed.notify_all();
        (deadline, true)
    }

    fn admit(&self, socket: &TcpStream) -> io::Result<Option<Lease>> {
        let mut state = self.state();
        if state.deadline.is_some() {
            return Ok(None);
        }
        let id = state.next_id;
        let next_id = id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("HTTP connection identity exhausted"))?;
        state.connections.insert(
            id,
            Connection {
                socket: socket.try_clone()?,
                active: false,
            },
        );
        state.next_id = next_id;
        Ok(Some(Lease {
            shutdown: self.clone(),
            id,
        }))
    }

    fn drain(&self, deadline: Instant) -> Drain {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let (state, _) = self
            .shared
            .changed
            .wait_timeout_while(self.state(), remaining, |state| {
                !state.connections.is_empty()
            })
            .unwrap_or_else(PoisonError::into_inner);
        for connection in state.connections.values() {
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
    id: u64,
}

impl Lease {
    fn transition(&self, phase: RequestPhase) -> bool {
        let mut state = self.shutdown.state();
        if state.deadline.is_some() {
            return false;
        }
        let Some(connection) = state.connections.get_mut(&self.id) else {
            return false;
        };
        connection.active = !matches!(phase, RequestPhase::Idle);
        true
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.shutdown.state().connections.remove(&self.id);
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
        let address = listener.local_addr()?;
        listener.set_nonblocking(false)?;
        let shutdown = Shutdown {
            shared: Arc::new(Shared {
                address,
                state: Mutex::default(),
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
        let accepted = loop {
            if shutdown.is_stopping() {
                break Ok(());
            }
            let (stream, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    eprintln!("LitePulse HTTP accept: {error}");
                    // Give pending headers one timeout to free connections
                    // before retrying a listener resource error.
                    shutdown.wait_timeout(serve::HEADER_DEADLINE);
                    continue;
                }
            };
            let lease = match shutdown.admit(&stream) {
                Ok(Some(lease)) => lease,
                Ok(None) => break Ok(()),
                Err(error) => {
                    eprintln!("LitePulse HTTP connection registration: {error}");
                    drop(stream);
                    shutdown.wait_timeout(serve::HEADER_DEADLINE);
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
        let lease = shutdown.admit(&socket).unwrap().unwrap();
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
