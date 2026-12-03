#![forbid(unsafe_code)]

use std::{convert::Infallible, error::Error};

use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use litepulse_serve_probe::{
    ALLOC_BYTES, ALLOC_COUNT, BODY_LIMIT, CONNECTION_ID, Fixture, HEADER_DEADLINE, HEADER_LIMIT,
    SERVER_TIME, settings,
};
use tokio::net::TcpListener;

fn rejected(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::default())
        .expect("static HTTP response")
}

async fn reply(
    request: Request<Incoming>,
    fixture: &Fixture,
    id: u64,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if request.method() != Method::POST || request.uri().path() != "/" {
        return Ok(rejected(StatusCode::METHOD_NOT_ALLOWED));
    }
    let Ok(body) = Limited::new(request.into_body(), BODY_LIMIT)
        .collect()
        .await
    else {
        return Ok(rejected(StatusCode::PAYLOAD_TOO_LARGE));
    };
    let body = body.to_bytes();
    let Ok(measured) = fixture.measure(&body) else {
        return Ok(rejected(StatusCode::INTERNAL_SERVER_ERROR));
    };
    let mut response = Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(SERVER_TIME, measured.elapsed_ns.to_string())
        .header(CONNECTION_ID, id.to_string());
    if let Some((count, bytes)) = measured.allocations {
        response = response
            .header(ALLOC_COUNT, count.to_string())
            .header(ALLOC_BYTES, bytes.to_string());
    }
    Ok(response
        .body(Full::new(Bytes::from(measured.reply)))
        .expect("static headers and numeric values"))
}

fn main() -> Result<(), Box<dyn Error>> {
    let (fixture, address) = settings()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async move {
        let listener = TcpListener::bind(address).await?;
        println!("READY {}", listener.local_addr()?);
        for id in 0.. {
            let (stream, _) = listener.accept().await?;
            stream.set_nodelay(true)?;
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_DEADLINE)
                .max_buf_size(HEADER_LIMIT)
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(|request| reply(request, &fixture, id)),
                );
            if let Err(err) = connection.await {
                eprintln!("connection {id}: {err}");
            }
        }
        Ok(())
    })
}
