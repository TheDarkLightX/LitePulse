#![forbid(unsafe_code)]

use std::{error::Error, net::TcpListener};

use litepulse::serve::{self, Response};
use litepulse_serve_probe::{
    ALLOC_BYTES, ALLOC_COUNT, CONNECTION_ID, SERVER_TIME, invalid_data, settings,
};

fn main() -> Result<(), Box<dyn Error>> {
    let (fixture, address) = settings()?;
    let listener = TcpListener::bind(address)?;
    println!("READY {}", listener.local_addr()?);
    for (id, stream) in listener.incoming().enumerate() {
        let stream = stream?;
        if let Err(error) = serve::connection(stream, |request| {
            if request.method != "POST" || request.target != "/" {
                return Err(invalid_data("expected an HTTP/1.1 POST at /").into());
            }
            let measured = fixture.measure(request.body)?;
            let mut response = Response::json(measured.reply);
            response
                .headers
                .push((SERVER_TIME, measured.elapsed_ns.to_string()));
            response.headers.push((CONNECTION_ID, id.to_string()));
            if let Some((count, bytes)) = measured.allocations {
                response.headers.push((ALLOC_COUNT, count.to_string()));
                response.headers.push((ALLOC_BYTES, bytes.to_string()));
            }
            Ok(response)
        }) {
            eprintln!("connection {id}: {error}");
        }
    }
    Ok(())
}
