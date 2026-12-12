//! One static page polls `/api/status` and sends user-requested RPC lookups to its own origin.
//!
//! The page is compiled into the binary and loads nothing from another origin. Its content security
//! policy admits exactly the page's own script (by hash), its own styles, its inline icon and requests
//! to the same origin.

use std::sync::OnceLock;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

use crate::serve::Response;

const PAGE: &[u8] = include_bytes!("../assets/dashboard.html");
const SCRIPT_OPEN: &[u8] = b"<script>";
const SCRIPT_CLOSE: &[u8] = b"</script>";

/// Whether a request is for the status page.
///
/// `/dashboard` always is. `/` is when the client lists `text/html` in `Accept`, as a browser's
/// navigation does; any other `GET /` keeps its JSON-RPC meaning. Upstream's Go service routes the
/// page the same way.
pub fn wants(method: &str, path: &str, accepts_html: bool) -> bool {
    matches!(method, "GET" | "HEAD") && (path == "/dashboard" || (path == "/" && accepts_html))
}

/// The page with the headers that confine it.
pub fn response() -> Response {
    Response {
        status: "200 OK",
        body: PAGE.to_vec(),
        headers: vec![
            ("Content-Type", "text/html; charset=utf-8".into()),
            ("Content-Security-Policy", policy().into()),
            ("X-Content-Type-Options", "nosniff".into()),
            ("Referrer-Policy", "no-referrer".into()),
            // The page is replaced with the binary; a kept copy could outlive an upgrade.
            ("Cache-Control", "no-store".into()),
        ],
    }
}

fn policy() -> &'static str {
    static POLICY: OnceLock<String> = OnceLock::new();
    POLICY.get_or_init(|| {
        let script = script(PAGE).expect("the status page holds exactly one script element");
        format!(
            "default-src 'none'; script-src 'sha256-{}'; style-src 'unsafe-inline'; img-src data:; \
             connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            STANDARD.encode(Sha256::digest(script))
        )
    })
}

/// The text of the page's script element, when the page holds exactly one.
fn script(page: &[u8]) -> Option<&[u8]> {
    let open = find(page, SCRIPT_OPEN)?;
    let start = open + SCRIPT_OPEN.len();
    let end = start + find(&page[start..], SCRIPT_CLOSE)?;
    let after = &page[end + SCRIPT_CLOSE.len()..];
    (find(after, b"<script").is_none() && find(&page[..open], b"<script").is_none())
        .then_some(&page[start..end])
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::status::{Status, Usage};

    fn header<'a>(response: &'a Response, name: &str) -> &'a str {
        response
            .headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .unwrap()
    }

    #[test]
    fn routes_the_page_like_upstream() {
        assert!(wants("GET", "/dashboard", false));
        assert!(wants("HEAD", "/dashboard", false));
        assert!(wants("GET", "/", true));
        assert!(!wants("GET", "/", false));
        assert!(!wants("POST", "/", true));
        assert!(!wants("POST", "/dashboard", true));
        assert!(!wants("GET", "/api/status", true));
    }

    #[test]
    fn the_page_names_no_other_origin() {
        let page = std::str::from_utf8(PAGE).unwrap();
        for scheme in ["http://", "https://", "ws://", "wss://"] {
            assert!(!page.contains(scheme), "the page names {scheme}");
        }
        for loader in [
            " src=", "@import", "url(", "<iframe", "<object", "<embed", "<form",
        ] {
            assert!(!page.contains(loader), "the page uses {loader}");
        }
        // The icon is inline. The one navigation is to status with JavaScript off.
        assert_eq!(page.matches(" href=").count(), 2);
        let fallback = page
            .split_once("<noscript>")
            .unwrap()
            .1
            .split_once("</noscript>")
            .unwrap()
            .0;
        assert!(fallback.contains(r#"<a href="api/status">"#));
        assert!(page.contains("<link rel=\"icon\" href=\"data:image/svg+xml;base64,"));
        assert_eq!(page.matches("fetch(").count(), 2);
        assert!(page.contains("fetch(\"api/status\""));
        assert!(page.contains("const rpcUrl = location.origin + location.pathname"));
        let lookup = r#"fetch(rpcUrl, { method: "POST", mode: "same-origin", redirect: "error""#;
        assert!(page.contains(lookup));
    }

    #[test]
    fn lookup_has_a_label_keyboard_control_and_live_feedback() {
        let page = std::str::from_utf8(PAGE).unwrap();
        for binding in [
            r#"for="lookupInput""#,
            r#"aria-describedby="lookupHelp""#,
            r#"id="lookupButton" type="button""#,
            r#"id="lookupMessage" role="status""#,
            r#"$("lookupInput").addEventListener("input", clearLookup)"#,
            r#"event.key === "Enter""#,
            r#"$("lookupButton").addEventListener("click", lookup)"#,
        ] {
            assert!(page.contains(binding), "{binding}");
        }
    }

    #[test]
    fn the_dashboard_shows_readiness_and_the_operator_fields_before_details() {
        let page = std::str::from_utf8(PAGE).unwrap();
        let overview = page.split_once(r#"<div class="details">"#).unwrap().0;
        for field in [
            "serviceState",
            "blockers",
            "nextAction",
            "headAge",
            "peers",
            "bodiesRange",
            "receiptsRange",
            "traceDrops",
            "privacyMode",
        ] {
            assert!(overview.contains(&format!(r#"id="{field}""#)), "{field}");
        }
        for binding in [
            r#"s.nextAction ||"#,
            r#"peerCounts(s.p2p || {}, c)"#,
            r#"heldRange(w.bodiesFrom, w.bodiesThrough, coverage.canonicalBodies)"#,
            r#"heldRange(w.receiptsFrom, w.receiptsThrough, coverage.canonicalReceipts)"#,
            r#"traceDrops(s.requestTrace)"#,
        ] {
            assert!(page.contains(binding), "{binding}");
        }
    }

    #[test]
    fn the_dashboard_exposes_update_and_scroll_controls() {
        let page = std::str::from_utf8(PAGE).unwrap();
        assert!(page.contains(r#"id="pause" type="button" aria-pressed="false" hidden"#));
        assert!(page.contains(r#"id="dashboard" hidden"#));
        assert!(page.contains(r#"class="scroll" tabindex="0" role="region""#));
        assert!(page.contains(":focus-visible"));
        assert!(page.contains("prefers-color-scheme: light"));
        for motion in [
            "animation:",
            "@keyframes",
            "transition:",
            "scroll-behavior: smooth",
        ] {
            assert!(!page.contains(motion), "the page uses {motion}");
        }
    }

    #[test]
    fn the_dashboard_omits_unused_verification_counters() {
        let page = std::str::from_utf8(PAGE).unwrap();
        for unused in [
            "s.verified",
            "proofsFailed",
            r#"id="proofs""#,
            "cacheHitRatio",
        ] {
            assert!(!page.contains(unused), "{unused}");
        }
        for measured in [r#"id="requests""#, r#"id="latency""#] {
            assert!(page.contains(measured), "{measured}");
        }
    }

    #[test]
    fn status_text_is_never_inserted_as_markup() {
        let page = std::str::from_utf8(PAGE).unwrap();
        for sink in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
        ] {
            assert!(!page.contains(sink), "the page uses {sink}");
        }
    }

    #[test]
    fn the_policy_admits_this_script_and_no_other() {
        let body = script(PAGE).unwrap();
        let expected = format!(
            "script-src 'sha256-{}';",
            STANDARD.encode(Sha256::digest(body))
        );
        assert!(policy().contains(&expected));
        assert!(policy().starts_with("default-src 'none';"));
        assert!(policy().contains("connect-src 'self';"));
        assert!(!policy().contains("script-src 'unsafe-inline'"));
        assert!(!policy().contains('*'));
        // No element carries an inline handler, which the hash would not admit.
        let page = std::str::from_utf8(PAGE).unwrap();
        for handler in [" onclick=", " onload=", " onerror=", "javascript:"] {
            assert!(!page.contains(handler), "the page uses {handler}");
        }
    }

    /// The top-level status fields the script reads: each `s.NAME` where
    /// `s` is the status object, not the end of a longer name.
    fn status_fields(script: &str) -> BTreeSet<&str> {
        let identifier = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
        script
            .match_indices("s.")
            .filter(|(at, _)| !script[..*at].ends_with(identifier))
            .map(|(at, _)| {
                let rest = &script[at + 2..];
                &rest[..rest.find(|c: char| !identifier(c)).unwrap_or(rest.len())]
            })
            .filter(|name| !name.is_empty())
            .collect()
    }

    #[test]
    fn the_page_reads_only_fields_the_status_reports() {
        // Peer and chain observations are conditional. The route adds trace counts
        // when tracing is enabled.
        const OPTIONAL: [&str; 4] = ["head", "finalized", "p2p", "requestTrace"];
        let privacy = crate::privacy::Policy::default().status(true, true);
        let status = Status::new()
            .snapshot(None, Usage::default())
            .status_with_privacy(&privacy);
        assert_eq!(status["privacy"]["mode"], "standard");
        let script = std::str::from_utf8(script(PAGE).unwrap()).unwrap();
        let fields = status_fields(script);
        assert!(
            fields.contains("disk") && fields.contains("head"),
            "{fields:?}"
        );
        for field in fields {
            assert!(
                status.get(field).is_some() || OPTIONAL.contains(&field),
                "the page reads `{field}`, which /api/status does not report"
            );
        }
    }

    #[test]
    fn a_second_script_element_is_refused() {
        assert_eq!(script(b"<p><script>a</script></p>"), Some(b"a".as_slice()));
        assert_eq!(script(b"<script>a</script><script>b</script>"), None);
        assert_eq!(script(b"<script src=x></script><script>b</script>"), None);
        assert_eq!(script(b"<script>a"), None);
        assert_eq!(script(b"<p>no script</p>"), None);
    }

    #[test]
    fn the_response_confines_the_page() {
        let response = response();
        assert_eq!(response.status, "200 OK");
        assert_eq!(response.body, PAGE);
        assert_eq!(
            header(&response, "content-type"),
            "text/html; charset=utf-8"
        );
        assert_eq!(header(&response, "x-content-type-options"), "nosniff");
        assert_eq!(header(&response, "referrer-policy"), "no-referrer");
        assert_eq!(header(&response, "cache-control"), "no-store");
        assert_eq!(header(&response, "content-security-policy"), policy());
    }
}
