#![forbid(unsafe_code)]

use std::{
    env,
    error::Error,
    net::{SocketAddr, TcpListener},
    num::NonZeroUsize,
    path::PathBuf,
    sync::Arc,
    thread,
};

use litepulse::{
    Rpc,
    follow::Follower,
    head::{Beacon, HeaderWindow, WindowConfig},
    peers::PeerPool,
};

const USAGE: &str = "usage: litepulse --listen <IP:PORT> \
    [--beacon <URL> --beacon.max-response-bytes <BYTES> --peers <FILE> --datadir <DIRECTORY>] \
    [--headers.window <BLOCKS>] [--logs.window <BLOCKS>] \
    [--blocks.window <BLOCKS>] [--state.window <BLOCKS>]";

struct Settings {
    address: SocketAddr,
    follower: Option<Follower>,
}

fn settings() -> Result<Option<Settings>, Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let mut address = None;
    let mut beacon = None;
    let mut response_bytes = None::<NonZeroUsize>;
    let mut peers = None::<PathBuf>;
    let mut datadir = None::<PathBuf>;
    let mut windows = WindowConfig::default();
    while let Some(flag) = args.next() {
        let flag = flag.to_str().ok_or(USAGE)?;
        if flag == "--help" || flag == "-h" {
            return Ok(None);
        }
        let value = args.next().ok_or(USAGE)?;
        match flag {
            "--peers" => peers = Some(value.into()),
            "--datadir" => datadir = Some(value.into()),
            flag => {
                let value = value.to_str().ok_or(USAGE)?;
                match flag {
                    "--listen" => address = Some(value.parse()?),
                    "--beacon" => beacon = Some(value.to_owned()),
                    "--beacon.max-response-bytes" => response_bytes = Some(value.parse()?),
                    "--headers.window" => windows.headers = value.parse()?,
                    "--logs.window" => windows.logs = value.parse()?,
                    "--blocks.window" => windows.blocks = value.parse()?,
                    "--state.window" => windows.state = value.parse()?,
                    _ => return Err(USAGE.into()),
                }
            }
        }
    }
    let address = address.ok_or(USAGE)?;
    let follower = match (beacon, response_bytes, peers, datadir) {
        (None, None, None, None) => None,
        (Some(beacon), Some(response_bytes), Some(peers), Some(datadir)) => {
            let beacon = Beacon::new(&beacon, response_bytes)?;
            let window = HeaderWindow::new(windows)?;
            std::fs::create_dir_all(&datadir)?;
            let peers = PeerPool::with_remembered(
                peers,
                datadir.join("nodekey"),
                Some(&datadir.join("p2p/good-peers.txt")),
            )?;
            Some(Follower::new(beacon, peers, window))
        }
        _ => return Err(USAGE.into()),
    };
    Ok(Some(Settings { address, follower }))
}

fn main() -> Result<(), Box<dyn Error>> {
    let Some(settings) = settings()? else {
        println!("{USAGE}");
        return Ok(());
    };
    let listener = TcpListener::bind(settings.address)?;
    let rpc = Arc::new(Rpc::default());
    let follower = if let Some(follower) = settings.follower {
        let follower = Arc::new(follower);
        let task = Arc::clone(&follower);
        let prepare = Arc::clone(&rpc);
        thread::Builder::new()
            .name("litepulse-head".to_owned())
            .spawn(move || {
                if let Err(error) = task.run_with(|follower| prepare.prepare(follower)) {
                    eprintln!("LitePulse follower: {error}");
                }
            })?;
        Some(follower)
    } else {
        None
    };
    eprintln!("LitePulse listening on {}", listener.local_addr()?);
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                eprintln!("LitePulse HTTP accept: {error}");
                // Allow a header timeout to release sockets after a resource error.
                thread::sleep(litepulse::serve::HEADER_DEADLINE);
                continue;
            }
        };
        let rpc = Arc::clone(&rpc);
        let follower = follower.clone();
        if let Err(error) = thread::Builder::new()
            .name("litepulse-http".to_owned())
            .spawn(move || {
                let _ = litepulse::serve::connection(stream, |request| {
                    Ok(rpc.reply(request, follower.as_deref())?)
                });
            })
        {
            eprintln!("LitePulse HTTP worker: {error}");
        }
    }
    Ok(())
}
