#![forbid(unsafe_code)]

mod census;
mod probe;
mod shape;
mod shape_proof;

use std::{
    collections::HashSet,
    env, fs,
    path::Path,
    time::{Duration, Instant},
};

use k256::{SecretKey, elliptic_curve::Generate};

use crate::probe::{Mode, Result, Run, Target, load_peers};

const USAGE: &str = "usage: litepulse-netprobe probe|account|interactive|census PEERS TARGET OUT SECONDS [REFEREE_OR_EXCLUDED_PEERS]";

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let mode = args.next().ok_or(USAGE)?;
    if mode == "shape" {
        return shape::run(args);
    }
    let peers = load_peers(Path::new(&args.next().ok_or(USAGE)?))?;
    let target = Target::load(Path::new(&args.next().ok_or(USAGE)?))?;
    let directory = args.next().ok_or(USAGE)?;
    let out = Path::new(&directory);
    let budget = args
        .next()
        .ok_or(USAGE)?
        .to_str()
        .ok_or(USAGE)?
        .parse::<u64>()?;
    let extra = args.next();
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let key = SecretKey::try_generate()?;
    let start = Instant::now();
    let stop = start
        .checked_add(Duration::from_secs(budget))
        .ok_or("pass duration too long")?;

    if mode == "census" {
        let excluded = extra
            .as_deref()
            .map(Path::new)
            .map(load_peers)
            .transpose()?
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.node_id())
            .collect();
        return census::run(
            &Run {
                out,
                target: &target,
                key: &key,
                start,
                stop,
                referee: None,
            },
            peers,
            excluded,
        );
    }
    let mode = match mode.to_str() {
        Some("probe") => Mode::All,
        Some("account") => Mode::Account,
        Some("interactive") if peers.len() == 1 => Mode::Interactive,
        _ => return Err(USAGE.into()),
    };
    fs::create_dir_all(out)?;
    let referee = extra.as_deref().map(Path::new);
    let run = Run {
        out,
        target: &target,
        key: &key,
        start,
        stop,
        referee,
    };
    let mut seen = HashSet::new();
    for (ordinal, peer) in peers.iter().enumerate() {
        if Instant::now() >= stop {
            break;
        }
        if seen.insert(peer.node_id()) {
            run.peer(peer, mode, ordinal)?;
        }
    }
    Ok(())
}
