//! Access rules of the public listener: the Host names it serves, the browser
//! origins it lets read responses, and the bearer token it may require.
//!
//! The order follows go-ethereum's HTTP handler stack (node/rpcstack.go,
//! `NewHTTPHandlerStack`): the Host check runs first, a CORS preflight from an
//! allowed origin is answered before authentication, and the token is checked
//! before the request reaches the service.

use std::net::IpAddr;

use crate::{
    jwt::JwtSecret,
    serve::{Request, Response},
};

/// The Host names served by default. go-ethereum's `--http.vhosts` defaults to
/// `localhost` (node/defaults.go, `HTTPVirtualHosts`).
pub const DEFAULT_HOSTS: &str = "localhost";

/// How long a browser may cache a preflight answer, in seconds: go-ethereum's
/// CORS handler sets `MaxAge: 600` (node/rpcstack.go, `newCorsHandler`).
const PREFLIGHT_MAX_AGE: &str = "600";

/// The methods a cross-origin caller may use: go-ethereum's CORS handler allows
/// POST and GET (node/rpcstack.go, `newCorsHandler`).
const PREFLIGHT_METHODS: &str = "POST, GET";

/// A list from the command line, where `*` admits every value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Allowed {
    Any,
    /// Lower-case entries, compared with ASCII case ignored.
    Only(Vec<String>),
}

impl Allowed {
    /// Parses a comma-separated list. Empty entries are ignored, so an empty
    /// value admits nothing.
    pub fn parse(list: &str) -> Self {
        let entries: Vec<String> = list
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        if entries.iter().any(|entry| entry == "*") {
            Self::Any
        } else {
            Self::Only(entries)
        }
    }

    fn admits(&self, value: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Only(entries) => entries
                .iter()
                .any(|entry| entry.eq_ignore_ascii_case(value)),
        }
    }
}

pub struct Access {
    hosts: Allowed,
    origins: Allowed,
    token: Option<JwtSecret>,
}

impl Default for Access {
    fn default() -> Self {
        Self::new(Allowed::parse(DEFAULT_HOSTS), Allowed::parse(""), None)
    }
}

impl Access {
    pub fn new(hosts: Allowed, origins: Allowed, token: Option<JwtSecret>) -> Self {
        Self {
            hosts,
            origins,
            token,
        }
    }

    /// Answers `request` with `handler` if the access rules admit it, and
    /// otherwise with the refusal.
    pub fn respond<E>(
        &self,
        request: Request<'_>,
        handler: impl FnOnce(Request<'_>) -> Result<Response, E>,
    ) -> Result<Response, E> {
        let headers = request.access;
        if !self.admits_host(headers.host) {
            return Ok(Response {
                status: "403 Forbidden",
                body: b"invalid host specified\n".to_vec(),
                headers: vec![
                    ("Content-Type", "text/plain; charset=utf-8".to_owned()),
                    ("X-Content-Type-Options", "nosniff".to_owned()),
                ],
            });
        }
        let origin = headers
            .origin
            .filter(|origin| self.origins.admits(origin))
            .map(|origin| match self.origins {
                Allowed::Any => "*".to_owned(),
                Allowed::Only(_) => origin.to_owned(),
            });
        let preflight =
            request.method == "OPTIONS" && headers.preflight_method.is_some() && origin.is_some();
        let mut cors = Vec::new();
        if let Some(origin) = origin {
            cors.push(("Access-Control-Allow-Origin", origin));
        }
        // An answer that depends on the origin must say so to caches.
        if matches!(&self.origins, Allowed::Only(entries) if !entries.is_empty()) {
            cors.push(("Vary", "Origin".to_owned()));
        }
        if preflight {
            cors.push(("Access-Control-Allow-Methods", PREFLIGHT_METHODS.to_owned()));
            if let Some(requested) = headers.preflight_headers.filter(|list| is_token_list(list)) {
                cors.push(("Access-Control-Allow-Headers", requested.to_owned()));
            }
            cors.push(("Access-Control-Max-Age", PREFLIGHT_MAX_AGE.to_owned()));
            return Ok(Response {
                status: "204 No Content",
                body: Vec::new(),
                headers: cors,
            });
        }
        if let Some(token) = &self.token
            && let Err(error) = token.authorize(request.authorization)
        {
            let mut response = error.response();
            response.headers.extend(cors);
            return Ok(response);
        }
        let mut response = handler(request)?;
        response.headers.extend(cors);
        Ok(response)
    }

    /// Whether the request may be served under its `Host`. An IP address cannot
    /// be rebound by DNS, so it is always served, as go-ethereum's
    /// `virtualHostHandler` does; so is a request without a Host, which HTTP/1.0
    /// allows and a browser never sends.
    fn admits_host(&self, host: Option<&str>) -> bool {
        let Some(host) = host else {
            return true;
        };
        let name = host_name(host);
        let address = name
            .strip_prefix('[')
            .and_then(|name| name.strip_suffix(']'))
            .unwrap_or(name);
        address.parse::<IpAddr>().is_ok() || self.hosts.admits(name)
    }
}

/// The name in a Host value, without its port.
fn host_name(host: &str) -> &str {
    if host.parse::<IpAddr>().is_ok() {
        return host;
    }
    let (name, port) = match host.strip_prefix('[') {
        // A bracketed IPv6 address, then nothing or a port.
        Some(rest) => match rest.split_once(']') {
            Some((address, port)) => (&host[..address.len() + 2], port),
            None => return host,
        },
        None => match host.rsplit_once(':') {
            Some((name, _)) => (name, &host[name.len()..]),
            None => return host,
        },
    };
    match port.strip_prefix(':') {
        Some(digits) if digits.bytes().all(|byte| byte.is_ascii_digit()) => name,
        None if port.is_empty() => name,
        _ => host,
    }
}

/// Whether a value is a comma-separated list of field names, so that it can be
/// repeated in a response header unchanged.
fn is_token_list(list: &str) -> bool {
    list.split(',').all(|name| {
        let name = name.trim_matches([' ', '\t']);
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte))
    })
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        time::{SystemTime, UNIX_EPOCH},
    };

    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    use super::*;
    use crate::serve::AccessHeaders;

    const KEY: [u8; 32] = [7; 32];

    fn request<'a>(
        method: &'a str,
        authorization: Option<&'a str>,
        access: AccessHeaders<'a>,
    ) -> Request<'a> {
        Request {
            method,
            target: "/",
            body: b"",
            authorization,
            accepts_html: false,
            access,
        }
    }

    fn host(host: &str) -> AccessHeaders<'_> {
        AccessHeaders {
            host: Some(host),
            ..AccessHeaders::default()
        }
    }

    /// Answers through `access` with a handler that marks the response, and
    /// returns its status, its headers and whether the handler ran.
    fn answer(
        access: &Access,
        request: Request<'_>,
    ) -> (&'static str, Vec<(String, String)>, bool) {
        let response = access
            .respond(request, |_| {
                Ok::<_, Infallible>(Response {
                    status: "200 OK",
                    body: b"served".to_vec(),
                    headers: Vec::new(),
                })
            })
            .unwrap();
        let served = response.body == b"served";
        let headers = response
            .headers
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect();
        (response.status, headers, served)
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }

    fn token(issued_at: u64) -> String {
        let encode = |json: &str| URL_SAFE_NO_PAD.encode(json);
        let signing_input = format!(
            "{}.{}",
            encode(r#"{"alg":"HS256","typ":"JWT"}"#),
            encode(&format!(r#"{{"iat":{issued_at}}}"#))
        );
        let mut mac = Hmac::<Sha256>::new_from_slice(&KEY).unwrap();
        mac.update(signing_input.as_bytes());
        let tag = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("Bearer {signing_input}.{tag}")
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn serves_loopback_names_and_addresses_and_refuses_other_names_by_default() {
        let access = Access::default();
        for served in [
            "localhost",
            "localhost:8545",
            "LocalHost:8545",
            "127.0.0.1",
            "127.0.0.1:8545",
            "[::1]:8545",
            "[::1]",
            "::1",
            "192.0.2.7:8545",
        ] {
            assert_eq!(
                answer(&access, request("POST", None, host(served))),
                ("200 OK", Vec::new(), true),
                "{served}"
            );
        }
        for refused in [
            "evil.example",
            "evil.example:8545",
            "localhost.evil.example",
            "localhost.",
            "localhost:8545:1",
            "[::1",
            "[::1]x",
            "[::1]:80x",
            "127.0.0.1.nip.io:8545",
        ] {
            let (status, headers, served) = answer(&access, request("POST", None, host(refused)));
            assert_eq!((status, served), ("403 Forbidden", false), "{refused}");
            assert_eq!(
                header(&headers, "Content-Type"),
                Some("text/plain; charset=utf-8")
            );
        }
        // HTTP/1.0 allows a request without a Host; no browser sends one.
        assert!(answer(&access, request("POST", None, AccessHeaders::default())).2);
    }

    #[test]
    fn configured_names_replace_the_default_and_a_star_serves_every_name() {
        let access = Access::new(Allowed::parse(" Node.LAN , ,"), Allowed::parse(""), None);
        assert!(answer(&access, request("POST", None, host("node.lan:8545"))).2);
        assert!(!answer(&access, request("POST", None, host("localhost:8545"))).2);
        assert!(answer(&access, request("POST", None, host("127.0.0.1:8545"))).2);
        let access = Access::new(Allowed::parse("a,*"), Allowed::parse(""), None);
        assert!(answer(&access, request("POST", None, host("evil.example"))).2);
        let access = Access::new(Allowed::parse(""), Allowed::parse(""), None);
        assert!(!answer(&access, request("POST", None, host("localhost"))).2);
        assert!(answer(&access, request("POST", None, host("[::1]:1"))).2);
    }

    #[test]
    fn sends_no_cors_header_unless_the_origin_is_configured() {
        let preflight = AccessHeaders {
            host: Some("localhost"),
            origin: Some("https://evil.example"),
            preflight_method: Some("POST"),
            preflight_headers: Some("content-type"),
        };
        // By default a cross-origin request gets the plain answer, and a
        // preflight reaches the service, which answers it without CORS fields.
        let access = Access::default();
        assert_eq!(
            answer(&access, request("POST", None, preflight)),
            ("200 OK", Vec::new(), true)
        );
        assert_eq!(
            answer(&access, request("OPTIONS", None, preflight)),
            ("200 OK", Vec::new(), true)
        );
        // An origin outside the list is treated the same way.
        let access = Access::new(
            Allowed::parse(DEFAULT_HOSTS),
            Allowed::parse("https://app.example"),
            None,
        );
        let vary = vec![("Vary".to_owned(), "Origin".to_owned())];
        assert_eq!(
            answer(&access, request("OPTIONS", None, preflight)),
            ("200 OK", vary.clone(), true)
        );
        assert_eq!(
            answer(&access, request("POST", None, preflight)),
            ("200 OK", vary, true)
        );
    }

    #[test]
    fn answers_the_preflight_of_a_configured_origin_and_names_it_on_responses() {
        let access = Access::new(
            Allowed::parse(DEFAULT_HOSTS),
            Allowed::parse("https://app.example, http://localhost:3000"),
            Some(JwtSecret::from_bytes(KEY)),
        );
        let preflight = AccessHeaders {
            host: Some("localhost:8545"),
            origin: Some("https://APP.example"),
            preflight_method: Some("POST"),
            preflight_headers: Some("content-type, authorization"),
        };
        // The preflight carries no credentials, so it is answered before the token check.
        let (status, headers, served) = answer(&access, request("OPTIONS", None, preflight));
        assert_eq!((status, served), ("204 No Content", false));
        assert_eq!(
            headers,
            [
                ("Access-Control-Allow-Origin", "https://APP.example"),
                ("Vary", "Origin"),
                ("Access-Control-Allow-Methods", "POST, GET"),
                (
                    "Access-Control-Allow-Headers",
                    "content-type, authorization"
                ),
                ("Access-Control-Max-Age", "600"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
        );
        // A requested header list that is not a list of field names is not repeated.
        let odd = AccessHeaders {
            preflight_headers: Some("content-type, \"x\""),
            ..preflight
        };
        let (_, headers, _) = answer(&access, request("OPTIONS", None, odd));
        assert_eq!(header(&headers, "Access-Control-Allow-Headers"), None);
        // The request itself still needs the token, and its answer names the origin.
        let call = AccessHeaders {
            preflight_method: None,
            preflight_headers: None,
            ..preflight
        };
        let (status, headers, served) = answer(&access, request("POST", None, call));
        assert_eq!((status, served), ("401 Unauthorized", false));
        assert_eq!(
            header(&headers, "Access-Control-Allow-Origin"),
            Some("https://APP.example")
        );
        let bearer = token(now());
        let (status, headers, served) = answer(&access, request("POST", Some(&bearer), call));
        assert_eq!((status, served), ("200 OK", true));
        assert_eq!(
            header(&headers, "Access-Control-Allow-Origin"),
            Some("https://APP.example")
        );
        assert_eq!(header(&headers, "Vary"), Some("Origin"));
        // A star admits every origin and names none.
        let access = Access::new(Allowed::parse(DEFAULT_HOSTS), Allowed::parse("*"), None);
        let (status, headers, _) = answer(&access, request("OPTIONS", None, preflight));
        assert_eq!(status, "204 No Content");
        assert_eq!(header(&headers, "Access-Control-Allow-Origin"), Some("*"));
        assert_eq!(header(&headers, "Vary"), None);
    }

    #[test]
    fn a_configured_token_is_required_on_every_route_after_the_host_check() {
        let access = Access::new(
            Allowed::parse(DEFAULT_HOSTS),
            Allowed::parse(""),
            Some(JwtSecret::from_bytes(KEY)),
        );
        let local = host("127.0.0.1:8545");
        for method in ["POST", "GET", "HEAD", "OPTIONS"] {
            assert_eq!(
                answer(&access, request(method, None, local)).0,
                "401 Unauthorized"
            );
        }
        let stale = token(now() - 3_600);
        assert_eq!(
            answer(&access, request("POST", Some(&stale), local)).0,
            "401 Unauthorized"
        );
        let bearer = token(now());
        assert!(answer(&access, request("GET", Some(&bearer), local)).2);
        // A refused Host is refused before the token is read.
        assert_eq!(
            answer(
                &access,
                request("POST", Some(&bearer), host("evil.example"))
            )
            .0,
            "403 Forbidden"
        );
    }
}
