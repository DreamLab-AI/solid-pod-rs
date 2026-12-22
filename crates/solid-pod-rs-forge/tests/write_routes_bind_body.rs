//! AUD-010 in the forge: on every route, a NIP-98 event is accepted only with
//! the body it was signed for.
//!
//! Identity is resolved once, before dispatch
//! ([`ForgeService::resolve_agent_from`]), so the property is checked for each
//! route and method there. The route list is read from the router's `Route`
//! enum: a variant added without a sample here fails the test.

use std::collections::BTreeSet;

use bytes::Bytes;
use solid_pod_rs::auth::nip98;
use solid_pod_rs::auth::replay_guard::ClientOrigin;
use solid_pod_rs_forge::router::parse_route;
use solid_pod_rs_forge::{ForgeAgent, ForgeConfig, ForgeRequest, ForgeService};

const HOST: &str = "https://pod.example";
const SK: &str = "5555555555555555555555555555555555555555555555555555555555555555";
const BODY: &[u8] =
    br#"{"title":"intended","expectedBase":"0000000000000000000000000000000000000000"}"#;

/// One path per `Route` variant, relative to the forge prefix.
const SAMPLES: &[&str] = &[
    "/",
    "/casey",
    "/casey/demo.git/git-receive-pack",
    "/casey/demo",
    "/casey/demo/tree/main",
    "/casey/demo/blob/main/README.md",
    "/casey/demo/raw/main/README.md",
    "/casey/demo/commits/main",
    "/casey/demo/commit/main",
    "/casey/demo/branches",
    "/casey/demo/tags",
    "/casey/demo/blocktrails.json",
    "/casey/demo/issues",
    "/casey/demo/issues/new",
    "/casey/demo/issues/1",
    "/api/token",
    "/api/hosted/aa/bb",
    "/api/repos",
    "/api/repos/casey/demo",
    "/api/repos/casey/demo/mirror",
    "/api/repos/casey/demo/marks/enable",
    "/api/repos/casey/demo/nostr",
    "/api/repos/casey/demo/announce",
    "/casey/demo/marks",
    "/casey/demo/nothing-here",
    "/api/repos/casey/demo/fork",
    "/api/repos/casey/demo/compare/main...main",
    "/api/repos/casey/demo/pulls/1/merge",
    "/casey/demo/compare/main...main",
    "/casey/demo/pulls/1/merge",
    "/xlogin.js",
    "/api/repos/casey",
    "/api/repos/casey/demo/issues/1/labels",
    "/casey/demo/search",
    "/casey/demo/releases",
    "/casey/demo/archive/main.zip",
    "/api/repos/casey/demo/edit",
    "/api/repos/casey/demo/preview",
];

/// The variant names of `pub enum Route`, from its source.
fn variants() -> BTreeSet<String> {
    let source = include_str!("../src/router.rs");
    let start = source.find("pub enum Route {").unwrap();
    let end = start + source[start..].find("\n}\n").unwrap();
    source[start..end]
        .lines()
        .skip(1)
        .filter_map(|l| l.strip_prefix("    "))
        .filter(|l| l.starts_with(|c: char| c.is_ascii_uppercase()))
        .map(|l| l.trim_end_matches([',', '{', ' ']).to_string())
        .collect()
}

fn name(path: &str) -> String {
    let debug = format!("{:?}", parse_route(path));
    debug.split([' ', '{']).next().unwrap().to_string()
}

#[test]
fn every_route_has_a_sample() {
    let sampled: BTreeSet<_> = SAMPLES.iter().map(|p| name(p)).collect();
    assert_eq!(sampled, variants());
}

struct Forge {
    svc: ForgeService,
    _dir: tempfile::TempDir,
}

impl Forge {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let svc = ForgeService::new(ForgeConfig::default(), dir.path().join("plugin")).unwrap();
        Self { svc, _dir: dir }
    }

    /// The caller the forge sees for a request signed over `signed` (`None`:
    /// no `payload` tag) and delivered with `sent`.
    fn caller(&self, method: &str, path: &str, signed: Option<&[u8]>, sent: &[u8]) -> ForgeAgent {
        static LAST: std::sync::Mutex<u64> = std::sync::Mutex::new(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // A distinct id per event without moving `created_at` far: the secret
        // key varies instead.
        let mut n = LAST.lock().unwrap();
        *n += 1;
        let mut key = hex::decode(SK).unwrap();
        key[24..].copy_from_slice(&n.to_be_bytes());
        let path = format!("/forge{path}");
        let token = nip98::mint_with_payload(
            &format!("{HOST}{path}"),
            method,
            signed,
            &hex::encode(key),
            now,
        )
        .unwrap();
        let req = ForgeRequest {
            method: method.into(),
            path,
            query: String::new(),
            headers: vec![("authorization".into(), format!("Nostr {token}"))],
            raw_body: Bytes::copy_from_slice(sent),
            host_url: Some(HOST.into()),
        };
        self.svc
            .resolve_agent_from(&req, ClientOrigin::Unknown)
            .expect("no partition is full")
    }
}

#[test]
fn a_replaced_untagged_or_removed_body_is_refused_on_every_route() {
    let forge = Forge::new();
    let mut accepted = Vec::new();
    for path in SAMPLES {
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            for (what, signed, sent) in [
                ("replaced body", Some(BODY), &br#"{"title":"forged"}"#[..]),
                ("no payload tag", None, BODY),
                ("body removed", Some(BODY), b""),
            ] {
                if forge.caller(method, path, signed, sent) != ForgeAgent::Anonymous {
                    accepted.push(format!("{method} {path}: {what}"));
                }
            }
            for (what, signed, sent) in [
                ("as signed", Some(BODY), BODY),
                ("no body, no tag", None, &b""[..]),
                ("no body, its hash signed", Some(&b""[..]), b""),
            ] {
                assert!(
                    matches!(
                        forge.caller(method, path, signed, sent),
                        ForgeAgent::Nostr { .. }
                    ),
                    "{method} {path} refused a good request: {what}"
                );
            }
        }
    }
    assert!(accepted.is_empty(), "accepted:\n{}", accepted.join("\n"));
}
