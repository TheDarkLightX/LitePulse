#![forbid(unsafe_code)]

use std::{
    env,
    error::Error,
    net::{SocketAddr, TcpListener},
};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let usage = "usage: litepulse --listen <IP:PORT>";
    let address: SocketAddr = match (args.next(), args.next(), args.next()) {
        (Some(flag), Some(address), None) if flag == "--listen" => {
            address.into_string().map_err(|_| usage)?.parse()?
        }
        (Some(flag), None, None) if flag == "--help" || flag == "-h" => {
            println!("{usage}");
            return Ok(());
        }
        _ => return Err(usage.into()),
    };
    let listener = TcpListener::bind(address)?;
    eprintln!("LitePulse listening on {}", listener.local_addr()?);
    for stream in listener.incoming() {
        if let Err(error) = stream.map_err(|error| error.into()).and_then(|stream| {
            litepulse::serve::connection(stream, |request| Ok(litepulse::reply(request)?))
        }) {
            eprintln!("LitePulse HTTP connection: {error}");
        }
    }
    Ok(())
}
