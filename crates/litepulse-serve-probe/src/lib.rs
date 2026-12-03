#![forbid(unsafe_code)]

#[cfg(feature = "verified-warm")]
use litepulse_exec_probe::WarmFixture;
use serde_json::{Value, json};
use std::{
    env,
    error::Error,
    fs::File,
    io::{self, BufReader},
    net::SocketAddr,
    time::Duration,
};

// Match the vendored Go RPC's default HTTP body cap and the public batch cap.
pub const BODY_LIMIT: usize = 5 * 1024 * 1024;
pub const BATCH_LIMIT: usize = 100;
// Match the incumbent's HTTP listener header deadline and Go's header cap.
pub const HEADER_DEADLINE: Duration = Duration::from_secs(10);
pub const HEADER_LIMIT: usize = 1024 * 1024;
pub const SERVER_TIME: &str = "x-litepulse-serve-ns";
pub const CONNECTION_ID: &str = "x-litepulse-connection";
pub const ALLOC_COUNT: &str = "x-litepulse-alloc-count";
pub const ALLOC_BYTES: &str = "x-litepulse-alloc-bytes";

pub struct Measurement {
    pub reply: Vec<u8>,
    pub elapsed_ns: u128,
    pub allocations: Option<(u64, u64)>,
}

pub struct Fixture {
    entries: Vec<Entry>,
    #[cfg(feature = "verified-warm")]
    execution: WarmFixture,
}

struct Entry {
    method: String,
    params: Value,
    #[cfg(not(feature = "verified-warm"))]
    result: Value,
}

fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

impl Fixture {
    fn from_json(data: Value) -> Result<Self, Box<dyn Error>> {
        #[cfg(feature = "verified-warm")]
        let mut data = data;
        let entries = data
            .get("entries")
            .and_then(Value::as_array)
            .ok_or("serving fixture has no entries array")?
            .iter()
            .map(|entry| {
                Some(Entry {
                    method: entry.get("method")?.as_str()?.to_owned(),
                    params: entry.get("params")?.clone(),
                    #[cfg(not(feature = "verified-warm"))]
                    result: entry.get("result")?.clone(),
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or("invalid serving fixture entry")?;
        #[cfg(feature = "verified-warm")]
        let execution = {
            let value = data
                .get_mut("execution_fixture")
                .ok_or("serving fixture has no execution witness")?
                .take();
            let head = value
                .get("head")
                .and_then(|header| header.get("number"))
                .and_then(Value::as_str)
                .ok_or("execution witness has no block number")?;
            if entries
                .iter()
                .any(|entry: &Entry| entry.params.get(1).and_then(Value::as_str) != Some(head))
            {
                return Err("serving fixture selectors do not name the verified head".into());
            }
            let start = std::time::Instant::now();
            let execution =
                WarmFixture::from_value(value).map_err(|err| -> Box<dyn Error> { err })?;
            println!("VERIFIED_WARM_PREPARE_NS {}", start.elapsed().as_nanos());
            execution
        };
        Ok(Self {
            entries,
            #[cfg(feature = "verified-warm")]
            execution,
        })
    }

    #[cfg(feature = "verified-warm")]
    fn execute(&self, entry: &Entry) -> Result<String, Box<dyn Error>> {
        let argument = entry.params.get(0).ok_or("missing fixture argument")?;
        match entry.method.as_str() {
            "eth_getBalance" => {
                let address = argument.as_str().ok_or("expected a fixture address")?;
                self.execution
                    .balance(address)
                    .map_err(|err| err as Box<dyn Error>)
            }
            "eth_call" => {
                let field = |key| {
                    argument
                        .get(key)
                        .and_then(Value::as_str)
                        .ok_or("expected a fixture call field")
                };
                self.execution
                    .call(field("from")?, field("to")?, field("data")?)
                    .map_err(|err| err as Box<dyn Error>)
            }
            _ => Err("invalid serving fixture method".into()),
        }
    }

    fn response(&self, id: &Value, entry: &Entry) -> Value {
        #[cfg(feature = "verified-warm")]
        let result = match self.execute(entry) {
            Ok(result) => result,
            Err(cause) => return error(id, -32000, &cause.to_string()),
        };
        #[cfg(not(feature = "verified-warm"))]
        let result = &entry.result;
        json!({"jsonrpc": "2.0", "id": id, "result": result})
    }

    fn dispatch(&self, input: &Value) -> Value {
        let (Some(id), Some(method), Some(params)) = (
            input.get("id"),
            input.get("method").and_then(Value::as_str),
            input.get("params"),
        ) else {
            return error(&Value::Null, -32600, "invalid request");
        };
        if input.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return error(id, -32600, "invalid request");
        }
        if let Some(entry) = self
            .entries
            .iter()
            .find(|entry| entry.method == method && &entry.params == params)
        {
            return self.response(id, entry);
        }
        if self.entries.iter().any(|entry| entry.method == method) {
            return error(id, -32000, "fixture state unavailable");
        }
        error(
            id,
            -32601,
            &format!("the method {method} does not exist/is not available"),
        )
    }

    pub fn reply(&self, body: &[u8]) -> serde_json::Result<Vec<u8>> {
        let input = match serde_json::from_slice::<Value>(body) {
            Ok(input) => input,
            Err(_) => return serde_json::to_vec(&error(&Value::Null, -32700, "parse error")),
        };
        if let Value::Array(items) = input {
            if items.is_empty() || items.len() > BATCH_LIMIT {
                return serde_json::to_vec(&error(&Value::Null, -32600, "invalid batch"));
            }
            let responses: Vec<_> = items.iter().map(|item| self.dispatch(item)).collect();
            return serde_json::to_vec(&responses);
        }
        serde_json::to_vec(&self.dispatch(&input))
    }

    pub fn measure(&self, body: &[u8]) -> serde_json::Result<Measurement> {
        let start = std::time::Instant::now();
        #[cfg(feature = "alloc-profile")]
        let (reply, allocations) = {
            let mut reply = Ok(Vec::new());
            let counts = allocation_counter::measure(|| reply = self.reply(body));
            (reply?, Some((counts.count_total, counts.bytes_total)))
        };
        #[cfg(not(feature = "alloc-profile"))]
        let (reply, allocations) = (self.reply(body)?, None);
        Ok(Measurement {
            reply,
            elapsed_ns: start.elapsed().as_nanos(),
            allocations,
        })
    }
}

pub fn settings() -> Result<(Fixture, SocketAddr), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let fixture = args
        .next()
        .ok_or("expected a fixture path and loopback listen address")?;
    let address: SocketAddr = args
        .next()
        .and_then(|arg| arg.into_string().ok())
        .ok_or("expected a loopback listen address")?
        .parse()?;
    if args.next().is_some() || !address.ip().is_loopback() {
        return Err("expected only a fixture path and loopback listen address".into());
    }
    let json: Value = serde_json::from_reader(BufReader::new(File::open(fixture)?))?;
    let fixture = Fixture::from_json(json)?;
    Ok((fixture, address))
}

pub fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
