use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use k256::{SecretKey, elliptic_curve::sec1::ToEncodedPoint};
use litepulse_wire::{
    discovery::{Endpoint, MAX_DATAGRAM, Neighbor, Packet, Payload, Record},
    messages::Hash,
};
use rand_core::OsRng;
use serde_json::{Value, json};

use crate::probe::{Mode, PeerOutcome, Result, Run, deadline, ns};

// go-pulse p2p/discover/v4_udp.go: response timeout and wire expiration.
const RESPONSE_WINDOW: Duration = Duration::from_millis(500);
const EXPIRATION: Duration = Duration::from_secs(20);
// go-pulse discover/table.go: FindNode may return up to one Kademlia bucket.
const BUCKET_SIZE: usize = 16;
// go-pulse discover/v4_udp.go newLookup rejects discovery nodes with low UDP ports.
const LAST_PRIVILEGED_PORT: u16 = 1024;
const VERSION: u64 = 4;

pub fn run(run: &Run<'_>, seeds: Vec<Neighbor>, excluded: HashSet<Hash>) -> Result<()> {
    fs::create_dir_all(run.out)?;
    let log = File::create(run.out.join("discovery.jsonl"))?;
    crawl(run, seeds, excluded, log)
}

struct Discovery<'a> {
    ipv4: UdpSocket,
    ipv6: Option<UdpSocket>,
    key: &'a SecretKey,
    stop: Instant,
    next_lookup: Instant,
}

fn crawl(
    run: &Run<'_>,
    seeds: Vec<Neighbor>,
    excluded: HashSet<Hash>,
    mut log: File,
) -> Result<()> {
    let ipv4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    let ipv6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok();
    let mut disc = Discovery {
        ipv4,
        ipv6,
        key: run.key,
        stop: run.stop,
        next_lookup: run.start,
    };
    let mut seen = HashSet::new();
    let mut frontier = Vec::new();
    for seed in seeds {
        if seen.insert(seed.node_id()) {
            frontier.push((seed, "pulsechain_bootnodes".to_string()));
        }
    }
    let mut round = 0_u64;
    let mut submitted = 0_usize;
    let mut candidate_count = 0_usize;
    let mut disconnected = false;
    'discovery: while !frontier.is_empty() && Instant::now() < run.stop {
        let mut next = Vec::new();
        round += 1;
        for (peer, source) in frontier {
            if Instant::now() >= run.stop {
                break;
            }
            let id = peer.node_id();
            let advertised = peer.endpoint;
            let (bonded, enr, nodes) = match disc.query(&peer) {
                Ok(result) => result,
                Err(error) => {
                    row(
                        &mut log,
                        &json!({"kind": "discovery_error", "peer": hex::encode(id), "error": error.to_string()}),
                    )?;
                    (false, None, vec![])
                }
            };
            for neighbor in nodes {
                if is_advertised_public(&neighbor) && seen.insert(neighbor.node_id()) {
                    let new_id = hex::encode(neighbor.node_id());
                    row(
                        &mut log,
                        &json!({
                            "kind": "found", "peer": new_id, "advertised_by": hex::encode(id),
                            "round": round, "ip": neighbor.endpoint.ip, "tcp": neighbor.endpoint.tcp,
                            "udp": neighbor.endpoint.udp, "observed_ns": ns(run.start.elapsed()),
                        }),
                    )?;
                    next.push((neighbor, hex::encode(id)));
                }
            }
            let record = enr.as_deref().map(Record::decode).transpose()?;
            let fork = record.as_ref().and_then(|record| record.fork_id());
            let correct_fork = fork.is_some_and(|fork| run.target.head.accepts_fork(fork));
            let snap = record
                .as_ref()
                .is_some_and(|record| record.advertises_snap());
            let dial_peer = record
                .as_ref()
                .filter(|_| correct_fork && snap && !excluded.contains(&id))
                .and_then(|record| dial_peer(record, &peer));
            let selected = dial_peer.is_some() && Instant::now() < run.stop;
            row(
                &mut log,
                &json!({
                    "kind": "candidate", "peer": hex::encode(id), "ordinal": candidate_count,
                    "advertised_by": source, "round": round, "observed_ns": ns(run.start.elapsed()),
                    "ip": advertised.ip, "udp": advertised.udp, "tcp": advertised.tcp, "udp_bonded": bonded,
                    "enode": enode_url(&peer)?,
                    "dial_enode": dial_peer.as_ref().map(enode_url).transpose()?,
                    "selected": selected, "excluded_control": excluded.contains(&id),
                    "enr": enr.as_ref().map(hex::encode),
                    "enr_seq": record.as_ref().map(|record| record.sequence()),
                    "enr_ipv4": record.as_ref().and_then(|record| record.ipv4_endpoint()).map(endpoint_json),
                    "enr_ipv6": record.as_ref().and_then(|record| record.ipv6_endpoint()).map(endpoint_json),
                    "enr_eth_hash": fork.map(|fork| hex::encode(fork.hash)), "enr_eth_next": fork.map(|fork| fork.next),
                    "enr_snap": snap, "enr_fork_compatible": correct_fork, "enr_predicted": correct_fork && snap,
                }),
            )?;
            let ordinal = candidate_count;
            candidate_count += 1;
            if let Some(peer) = dial_peer.filter(|_| selected && Instant::now() < run.stop) {
                submitted += 1;
                // A single in-flight session makes Disconnect a global stop
                // boundary, including while another candidate might be ready.
                if let PeerOutcome::Disconnected(reason) =
                    run.peer(&peer, Mode::VerifiedAccount, ordinal)?
                {
                    disconnected = true;
                    row(
                        &mut log,
                        &json!({
                            "kind": "disconnect_stop", "peer": hex::encode(id), "ordinal": ordinal,
                            "reason": reason, "observed_ns": ns(run.start.elapsed()),
                        }),
                    )?;
                    break 'discovery;
                }
            }
        }
        frontier = next;
    }
    row(
        &mut log,
        &json!({
            "kind": "discovery_end", "rounds_started": round, "found": seen.len(),
            "candidates": candidate_count, "dispatched": submitted,
            "elapsed_ns": ns(run.start.elapsed()),
            "stop": if disconnected { "disconnect" } else if Instant::now() >= run.stop { "time_allocation" } else { "fixed_point" },
        }),
    )
}

fn dial_peer(record: &Record<'_>, bonded: &Neighbor) -> Option<Neighbor> {
    // Use the TCP port signed by the same identity that proved control of the
    // discovery IP. NEIGHBORS advertises UDP endpoints for walking the DHT.
    let signed = [record.ipv4_endpoint(), record.ipv6_endpoint()]
        .into_iter()
        .flatten()
        .find(|endpoint| {
            endpoint.ip.to_canonical() == bonded.endpoint.ip.to_canonical() && endpoint.tcp != 0
        })?;
    let peer = Neighbor {
        key: bonded.key,
        endpoint: Endpoint {
            ip: bonded.endpoint.ip,
            tcp: signed.tcp,
            udp: bonded.endpoint.udp,
        },
    };
    is_advertised_public(&peer).then_some(peer)
}

fn row(log: &mut File, row: &Value) -> Result<()> {
    serde_json::to_writer(&mut *log, row)?;
    writeln!(log)?;
    log.flush()?;
    Ok(())
}

fn enode_url(peer: &Neighbor) -> Result<String> {
    let endpoint = peer.endpoint;
    let point = peer.key.to_encoded_point(false);
    let coordinates = point.as_bytes().get(1..).ok_or("invalid SEC1 node key")?;
    let mut url = format!(
        "enode://{}@{}",
        hex::encode(coordinates),
        endpoint.tcp_addr()
    );
    if endpoint.udp != endpoint.tcp {
        url.push_str(&format!("?discport={}", endpoint.udp));
    }
    Ok(url)
}

fn endpoint_json(endpoint: Endpoint) -> Value {
    json!({"ip": endpoint.ip, "tcp": endpoint.tcp, "udp": endpoint.udp})
}

fn is_advertised_public(peer: &Neighbor) -> bool {
    if peer.endpoint.udp <= LAST_PRIVILEGED_PORT {
        return false;
    }
    // The shared DHT can advertise private or loopback addresses. A public
    // sender cannot authorize a dial or discovery query into those networks.
    match peer.endpoint.ip.to_canonical() {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && !ip.is_broadcast()
                && !ip.is_documentation()
        }
        IpAddr::V6(ip) => {
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
                && !matches!(ip.segments(), [0x2001, 0x0db8, ..])
        }
    }
}

type Query = (bool, Option<Vec<u8>>, Vec<Neighbor>);

impl Discovery<'_> {
    fn socket(&self, address: SocketAddr) -> Result<&UdpSocket> {
        match address {
            SocketAddr::V4(_) => Ok(&self.ipv4),
            SocketAddr::V6(_) => self.ipv6.as_ref().ok_or("IPv6 UDP unavailable".into()),
        }
    }

    fn query(&mut self, peer: &Neighbor) -> Result<Query> {
        let address = peer.endpoint.udp_addr();
        let socket = self.socket(address)?;
        let local = socket.local_addr()?;
        let from = Endpoint {
            ip: local.ip(),
            udp: local.port(),
            tcp: 0,
        };
        let ping = Payload::Ping {
            version: VERSION,
            from,
            to: peer.endpoint,
            expires: expiration()?,
            sequence: None,
        };
        let mut bonded = false;
        self.exchange(peer, &ping, |packet, token| {
            if let Payload::Pong { reply, .. } = packet.into_payload()
                && token == reply
            {
                bonded = true;
            }
            Ok(bonded)
        })?;
        if !bonded {
            return Ok((false, None, vec![]));
        }

        // Match go-pulse ensureBond: leave a full response window for their
        // Ping, our Pong and processing of that endpoint proof before ENRRequest.
        // Receipt of our own Pong alone establishes only their endpoint.
        let bond_deadline = deadline(Instant::now(), RESPONSE_WINDOW, self.stop);
        self.receive_until(peer, bond_deadline, [0; size_of::<Hash>()], |_, _| {
            Ok(false)
        })?;

        let mut enr = None;
        let request = Payload::EnrRequest {
            expires: expiration()?,
        };
        self.exchange(peer, &request, |packet, token| {
            if let Payload::EnrResponse { reply, record } = packet.into_payload()
                && reply == token
                && record.key() == &peer.key
            {
                enr = Some(record.encode().to_vec());
            }
            Ok(enr.is_some())
        })?;

        let mut nodes = Vec::new();
        if let Some(delay) = self.next_lookup.checked_duration_since(Instant::now()) {
            thread::sleep(delay.min(self.stop.saturating_duration_since(Instant::now())));
        }
        if Instant::now() < self.stop {
            self.next_lookup = deadline(Instant::now(), RESPONSE_WINDOW, self.stop);
            let target = SecretKey::random(&mut OsRng).public_key();
            let query = Payload::FindNode {
                target,
                expires: expiration()?,
            };
            self.exchange(peer, &query, |packet, _| {
                if let Payload::Neighbors {
                    nodes: advertised, ..
                } = packet.into_payload()
                {
                    let available = BUCKET_SIZE.saturating_sub(nodes.len());
                    nodes.extend(advertised.into_iter().take(available));
                }
                Ok(nodes.len() == BUCKET_SIZE)
            })?;
        }
        Ok((bonded, enr, nodes))
    }

    fn exchange(
        &self,
        peer: &Neighbor,
        request: &Payload<'_>,
        receive: impl FnMut(Packet<'_>, Hash) -> Result<bool>,
    ) -> Result<()> {
        let address = peer.endpoint.udp_addr();
        let socket = self.socket(address)?;
        let packet = request.sign(self.key)?;
        let token = packet
            .get(..size_of::<Hash>())
            .ok_or("no discovery packet hash")?
            .try_into()?;
        let end = deadline(Instant::now(), RESPONSE_WINDOW, self.stop);
        if Instant::now() >= end {
            return Ok(());
        }
        socket.send_to(&packet, address)?;
        self.receive_until(peer, end, token, receive)
    }

    fn receive_until(
        &self,
        peer: &Neighbor,
        end: Instant,
        token: Hash,
        mut receive: impl FnMut(Packet<'_>, Hash) -> Result<bool>,
    ) -> Result<()> {
        let address = peer.endpoint.udp_addr();
        let socket = self.socket(address)?;
        // The extra byte distinguishes an oversize datagram from a maximum-sized
        // datagram on platforms that truncate a UDP receive buffer.
        let mut buffer = [0; MAX_DATAGRAM + 1];
        loop {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(());
            }
            socket.set_read_timeout(Some(remaining))?;
            let (length, source) = match socket.recv_from(&mut buffer) {
                Ok(result) => result,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Ok(());
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            };
            if source != address {
                continue;
            }
            let Some(bytes) = buffer.get(..length) else {
                continue;
            };
            let Ok(packet) = Packet::decode(bytes) else {
                continue;
            };
            if packet.signer() != &peer.key
                || packet
                    .payload()
                    .expiry()
                    .is_some_and(|expiry| expiry < timestamp())
            {
                continue;
            }
            if let Payload::Ping { from, .. } = packet.payload() {
                let reply = Payload::Pong {
                    to: Endpoint {
                        ip: source.ip(),
                        udp: source.port(),
                        tcp: from.tcp,
                    },
                    reply: packet.hash(),
                    expires: expiration()?,
                    sequence: None,
                };
                socket.send_to(&reply.sign(self.key)?, address)?;
            } else if receive(packet, token)? {
                return Ok(());
            }
        }
    }
}

fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

fn expiration() -> Result<u64> {
    timestamp()
        .checked_add(EXPIRATION.as_secs())
        .ok_or_else(|| "discovery expiration overflow".into())
}
