//! Pure startup decisions. The shell supplies config facts before it opens files or dials.
use serde_json::{Value, json};
use std::net::SocketAddr;

pub(crate) const ACCOUNT_BATCH: usize = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Standard,
    Private,
    Tor,
    Strict,
}

impl Mode {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        match value {
            "standard" => Ok(Self::Standard),
            "private" => Ok(Self::Private),
            "tor" => Ok(Self::Tor),
            "strict" => Ok(Self::Strict),
            _ => Err("--privacy expects standard, private, tor or strict"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Policy {
    mode: Mode,
    proxy: Option<SocketAddr>,
}

impl Policy {
    pub fn resolve(
        mode: Mode,
        proxy: Option<SocketAddr>,
        local: bool,
        fixed: bool,
        diagnostics: bool,
    ) -> Result<Self, &'static str> {
        let proxied = matches!(mode, Mode::Tor | Mode::Strict);
        if !proxied && proxy.is_some() {
            return Err("--tor-proxy requires --privacy tor or strict");
        }
        if mode != Mode::Standard {
            if !local {
                return Err(
                    "Privacy modes require loopback listeners and a numeric loopback --beacon",
                );
            }
            if !fixed {
                return Err("Privacy modes require a fixed --peers file");
            }
            if diagnostics {
                return Err(
                    "Disable request tracing, peer measurement and dial journaling for privacy modes",
                );
            }
        }
        let proxy = if proxied {
            let addr = proxy.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 9050)));
            if !addr.ip().is_loopback() || addr.port() == 0 {
                return Err("--tor-proxy requires a numeric loopback address and nonzero port");
            }
            Some(addr)
        } else {
            None
        };
        Ok(Self { mode, proxy })
    }
    pub fn proxy(self) -> Option<SocketAddr> {
        self.proxy
    }
    pub fn protected(self) -> bool {
        self.mode != Mode::Standard
    }
    pub fn strict(self) -> bool {
        self.mode == Mode::Strict
    }
    pub fn status(self, discovery: bool, relay: bool) -> Value {
        let mode = match self.mode {
            Mode::Standard => "standard",
            Mode::Private => "private",
            Mode::Tor => "tor",
            Mode::Strict => "strict",
        };
        json!({
            "mode": mode,
            "proxyRequired": self.proxy.is_some(),
            "ephemeralIdentity": self.protected(),
            "discovery": discovery,
            "transactionRelay": relay,
            "accountBatch": if self.strict() { ACCOUNT_BATCH } else { 1 },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incompatible_settings_are_errors_not_downgrades() {
        let local = Some("127.0.0.1:9050".parse().unwrap());
        for mode in [Mode::Private, Mode::Tor, Mode::Strict] {
            assert!(Policy::resolve(mode, None, false, true, false).is_err());
            assert!(Policy::resolve(mode, None, true, false, false).is_err());
            assert!(Policy::resolve(mode, None, true, true, true).is_err());
        }
        for mode in [Mode::Standard, Mode::Private] {
            assert!(Policy::resolve(mode, local, true, true, false).is_err());
        }
        for mode in [Mode::Tor, Mode::Strict] {
            assert_eq!(
                Policy::resolve(mode, None, true, true, false)
                    .unwrap()
                    .proxy(),
                local
            );
            for bad in ["192.0.2.1:9050", "127.0.0.1:0", "[::]:9050"] {
                assert!(
                    Policy::resolve(mode, Some(bad.parse().unwrap()), true, true, false).is_err()
                );
            }
        }
        assert!(Mode::parse("torr").is_err());
        assert!(Policy::resolve(Mode::Standard, None, false, false, true).is_ok());
    }
}
