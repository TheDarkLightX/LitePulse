//! Engine API bearer authentication with the shared JWT secret.

use std::{
    fmt,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde_json::Value;
use sha2::Sha256;

use crate::serve::{HEADER_LIMIT, Response};

// Engine API authentication specifies a shared 256-bit secret, HS256, and an
// issued-at tolerance of ±60 seconds: execution-apis/src/engine/authentication.md.
// https://github.com/ethereum/execution-apis/blob/main/src/engine/authentication.md
const SECRET_BYTES: usize = 256 / u8::BITS as usize;
const ISSUED_AT_TOLERANCE: Duration = Duration::from_secs(60);

// pulselite/cmd/pulselite/main.go:74–96 reads 32 hex-encoded bytes and accepts
// a 0x prefix. Allow one line including the prefix and an optional CRLF ending.
const SECRET_FILE_BYTES: usize = 2 * SECRET_BYTES + b"0x".len() + b"\r\n".len();
// RFC 7518 §3.2 specifies a 256-bit HS256 tag. RFC 7515 uses unpadded base64url.
const TAG_BYTES: usize = 256 / u8::BITS as usize;
const TAG_ENCODED_BYTES: usize = (TAG_BYTES * u8::BITS as usize).div_ceil(6);

type Hs256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct JwtSecret([u8; SECRET_BYTES]);

impl JwtSecret {
    pub fn from_bytes(secret: [u8; SECRET_BYTES]) -> Self {
        Self(secret)
    }

    pub fn read(path: impl AsRef<Path>) -> Result<Self, SecretError> {
        read_secret(File::open(path).map_err(SecretError::Io)?)
    }

    /// Writes a new secret from the operating system's random source to `path`,
    /// as one line of hex that only the file's owner can read. An existing file
    /// is never replaced.
    pub fn create(path: impl AsRef<Path>) -> io::Result<()> {
        let mut secret = [0; SECRET_BYTES];
        OsRng
            .try_fill_bytes(&mut secret)
            .map_err(|error| io::Error::other(error.to_string()))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(format!("{}\n", hex::encode(secret)).as_bytes())?;
        file.sync_all()
    }

    pub fn authorize(&self, authorization: Option<&str>) -> Result<(), AuthError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::Clock)?;
        self.authorize_duration(authorization, now)
    }

    pub fn authorize_at(&self, authorization: Option<&str>, now: u64) -> Result<(), AuthError> {
        self.authorize_duration(authorization, Duration::from_secs(now))
    }

    fn authorize_duration(
        &self,
        authorization: Option<&str>,
        now: Duration,
    ) -> Result<(), AuthError> {
        let token = authorization
            .and_then(|value| value.strip_prefix("Bearer "))
            .filter(|token| !token.is_empty())
            .ok_or(AuthError::MissingToken)?;
        // Match the outer HTTP header budget even if called outside the transport.
        if token.len() > HEADER_LIMIT {
            return Err(AuthError::InvalidToken);
        }
        let (envelope, signature) = token.rsplit_once('.').ok_or(AuthError::InvalidToken)?;
        let (header, payload) = envelope.split_once('.').ok_or(AuthError::InvalidToken)?;
        if header.is_empty()
            || payload.is_empty()
            || payload.contains('.')
            || signature.len() != TAG_ENCODED_BYTES
        {
            return Err(AuthError::InvalidToken);
        }

        // The base64 decode bound rounds up to a complete three-byte group.
        let mut signature_bytes = [0; TAG_BYTES.div_ceil(3) * 3];
        let tag_len = URL_SAFE_NO_PAD
            .decode_slice(signature, &mut signature_bytes)
            .map_err(|_| AuthError::InvalidToken)?;
        let tag = signature_bytes
            .get(..tag_len)
            .filter(|tag| tag.len() == TAG_BYTES)
            .ok_or(AuthError::InvalidToken)?;
        let mut mac = Hs256::new_from_slice(&self.0).map_err(|_| AuthError::InvalidToken)?;
        mac.update(envelope.as_bytes());
        mac.verify_slice(tag).map_err(|_| AuthError::InvalidToken)?;

        let header = decode_json(header)?;
        if header.get("alg").and_then(Value::as_str) != Some("HS256")
            || header.get("crit").is_some()
            || header.get("b64").is_some()
        {
            return Err(AuthError::InvalidToken);
        }

        let payload = decode_json(payload)?;
        let claims = payload.as_object().ok_or(AuthError::InvalidToken)?;
        // RFC 7519 §4.1.4 requires the current time to precede a supplied exp.
        if let Some(expiry) = claims.get("exp")
            && now >= numeric_date(expiry)?
        {
            return Err(AuthError::Expired);
        }
        let issued = numeric_date(claims.get("iat").ok_or(AuthError::MissingIssuedAt)?)?;
        if now.saturating_sub(issued) > ISSUED_AT_TOLERANCE {
            return Err(AuthError::Stale);
        }
        if issued.saturating_sub(now) > ISSUED_AT_TOLERANCE {
            return Err(AuthError::Future);
        }
        Ok(())
    }
}

fn decode_json(component: &str) -> Result<Value, AuthError> {
    // This engine requires no padding and rejects nonzero unused trailing bits.
    let bytes = URL_SAFE_NO_PAD
        .decode(component)
        .map_err(|_| AuthError::InvalidToken)?;
    serde_json::from_slice(&bytes).map_err(|_| AuthError::InvalidToken)
}

fn numeric_date(value: &Value) -> Result<Duration, AuthError> {
    if let Some(seconds) = value.as_u64() {
        return Ok(Duration::from_secs(seconds));
    }
    value
        .as_f64()
        .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
        .ok_or(AuthError::InvalidToken)
}

#[derive(Debug)]
pub enum SecretError {
    Io(io::Error),
    TooLarge,
    InvalidHex,
}

impl fmt::Display for SecretError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "read JWT secret: {error}"),
            Self::TooLarge => {
                formatter.write_str("JWT secret file is longer than one hex-encoded key")
            }
            Self::InvalidHex => {
                formatter.write_str("invalid JWT secret (want 32 hex-encoded bytes)")
            }
        }
    }
}

impl std::error::Error for SecretError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

fn read_secret(reader: impl Read) -> Result<JwtSecret, SecretError> {
    let mut input = Vec::new();
    reader
        .take((SECRET_FILE_BYTES + 1) as u64)
        .read_to_end(&mut input)
        .map_err(SecretError::Io)?;
    if input.len() > SECRET_FILE_BYTES {
        return Err(SecretError::TooLarge);
    }
    let trimmed = input.trim_ascii();
    let encoded = trimmed.strip_prefix(b"0x").unwrap_or(trimmed);
    let mut secret = [0; SECRET_BYTES];
    hex::decode_to_slice(encoded, &mut secret).map_err(|_| SecretError::InvalidHex)?;
    Ok(JwtSecret::from_bytes(secret))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthError {
    MissingToken,
    InvalidToken,
    MissingIssuedAt,
    Expired,
    Stale,
    Future,
    Clock,
}

impl AuthError {
    pub fn response(self) -> Response {
        Response {
            status: "401 Unauthorized",
            body: format!("{self}\n").into_bytes(),
            headers: vec![
                ("Content-Type", "text/plain; charset=utf-8".to_owned()),
                ("X-Content-Type-Options", "nosniff".to_owned()),
            ],
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MissingToken => "missing token",
            Self::InvalidToken => "invalid token",
            Self::MissingIssuedAt => "missing issued-at",
            Self::Expired => "token is expired",
            Self::Stale => "stale token",
            Self::Future => "future token",
            Self::Clock => "invalid local clock",
        })
    }
}

impl std::error::Error for AuthError {}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    // The published jwt.io HS256 example. Extending its example key with zeros
    // to 32 bytes is equivalent to HMAC's own zero padding of the original key.
    const KNOWN: &str = concat!(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    );
    const ISSUED: u64 = 1_516_239_022;
    const HEADER: &str = r#"{"alg":"HS256","typ":"JWT"}"#;

    fn key() -> [u8; SECRET_BYTES] {
        let literal = b"your-256-bit-secret";
        let mut key = [0; SECRET_BYTES];
        key[..literal.len()].copy_from_slice(literal);
        key
    }

    fn signed_envelope(envelope: &str) -> String {
        let mut mac = Hs256::new_from_slice(&key()).unwrap();
        mac.update(envelope.as_bytes());
        format!(
            "{envelope}.{}",
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        )
    }

    fn signed(header: &str, claims: &str) -> String {
        signed_envelope(&format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        ))
    }

    fn bearer(token: &str) -> String {
        format!("Bearer {token}")
    }

    #[test]
    fn verifies_the_known_signature_and_inclusive_issuance_window() {
        let jwt = JwtSecret::from_bytes(key());
        let authorization = bearer(KNOWN);
        for now in [ISSUED - 60, ISSUED, ISSUED + 60] {
            assert_eq!(jwt.authorize_at(Some(&authorization), now), Ok(()));
        }
        assert_eq!(
            jwt.authorize_at(Some(&authorization), ISSUED - 61),
            Err(AuthError::Future)
        );
        assert_eq!(
            jwt.authorize_at(Some(&authorization), ISSUED + 61),
            Err(AuthError::Stale)
        );
        let just_outside = Duration::from_secs(ISSUED + 60) + Duration::from_nanos(1);
        assert_eq!(
            jwt.authorize_duration(Some(&authorization), just_outside),
            Err(AuthError::Stale)
        );
    }

    #[test]
    fn rejects_bad_signatures_algorithms_and_noncanonical_encoding() {
        let jwt = JwtSecret::from_bytes(key());
        let portion = KNOWN.strip_suffix('c').unwrap();
        let claims = format!(r#"{{"iat":{ISSUED}}}"#);
        let padded_header = format!(
            "{}=.{}",
            URL_SAFE_NO_PAD.encode(HEADER),
            URL_SAFE_NO_PAD.encode(&claims)
        );
        for malformed in [
            format!("{portion}g"), // a canonical final character with different tag bits
            format!("{portion}d"), // identical tag bits with nonzero unused bits
            format!("{KNOWN}="),
            format!("{KNOWN}.extra"),
            signed_envelope(&padded_header),
            signed("not JSON", &claims),
            signed(r#"{"alg":"none"}"#, &claims),
            signed(r#"{"alg":"HS384"}"#, &claims),
            signed(r#"{"typ":"JWT"}"#, &claims),
            signed(r#"{"alg":"HS256","crit":["other"],"other":true}"#, &claims),
            signed(HEADER, "[]"),
        ] {
            assert_eq!(
                jwt.authorize_at(Some(&bearer(&malformed)), ISSUED),
                Err(AuthError::InvalidToken)
            );
        }
        let other_key = JwtSecret::from_bytes([1; SECRET_BYTES]);
        assert_eq!(
            other_key.authorize_at(Some(&bearer(KNOWN)), ISSUED),
            Err(AuthError::InvalidToken)
        );
    }

    #[test]
    fn handles_missing_and_expired_claims() {
        let jwt = JwtSecret::from_bytes(key());
        for authorization in [None, Some(""), Some("Basic abc"), Some("Bearer ")] {
            assert_eq!(
                jwt.authorize_at(authorization, ISSUED),
                Err(AuthError::MissingToken)
            );
        }
        assert_eq!(
            jwt.authorize_at(Some(&bearer(&signed(HEADER, "{}"))), ISSUED),
            Err(AuthError::MissingIssuedAt)
        );
        let expires = ISSUED + 1;
        let expiration = bearer(&signed(
            HEADER,
            &format!(r#"{{"iat":{ISSUED},"exp":{expires}}}"#),
        ));
        assert_eq!(jwt.authorize_at(Some(&expiration), ISSUED), Ok(()));
        assert_eq!(
            jwt.authorize_at(Some(&expiration), expires),
            Err(AuthError::Expired)
        );
        let fractional = bearer(&signed(
            HEADER,
            &format!(r#"{{"iat":{ISSUED},"exp":{ISSUED}.5}}"#),
        ));
        assert_eq!(
            jwt.authorize_duration(
                Some(&fractional),
                Duration::from_secs(ISSUED) + Duration::from_millis(499)
            ),
            Ok(())
        );
        assert_eq!(
            jwt.authorize_duration(
                Some(&fractional),
                Duration::from_secs(ISSUED) + Duration::from_millis(500)
            ),
            Err(AuthError::Expired)
        );

        let response = AuthError::MissingToken.response();
        assert_eq!(response.status, "401 Unauthorized");
        assert_eq!(response.body, b"missing token\n");
    }

    #[test]
    fn creates_an_owner_only_secret_that_reads_back_and_never_replaces_one() {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!("litepulse-jwt-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("jwt.hex");
        JwtSecret::create(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.len(), 2 * SECRET_BYTES + 1);
        assert!(text.ends_with('\n'));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(JwtSecret::read(&path).is_ok());
        let error = JwtSecret::create(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn reads_at_most_one_hex_key_and_one_overflow_byte() {
        let plain = hex::encode(key());
        for input in [plain.clone(), format!("0x{plain}\r\n")] {
            let jwt = read_secret(Cursor::new(input)).unwrap();
            assert_eq!(jwt.authorize_at(Some(&bearer(KNOWN)), ISSUED), Ok(()));
        }
        let mut oversized = Cursor::new(vec![b' '; SECRET_FILE_BYTES + 2]);
        assert!(matches!(
            read_secret(&mut oversized),
            Err(SecretError::TooLarge)
        ));
        assert_eq!(oversized.position(), (SECRET_FILE_BYTES + 1) as u64);
        assert!(matches!(
            read_secret(Cursor::new(&plain.as_bytes()[2..])),
            Err(SecretError::InvalidHex)
        ));
        assert!(matches!(
            read_secret(Cursor::new(format!("z{}", &plain[1..]))),
            Err(SecretError::InvalidHex)
        ));
    }
}
