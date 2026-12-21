//! The estate's NIP-98 conformance corpus, run through this crate's verifier
//! and replay guard at the shipped window.
//!
//! `tests/vectors/nip98/` is a verbatim copy of `contracts/nip98/v1/` from
//! `nostr-rust-forum` (branch `fix/estate-audit-2026-12-20`, commit
//! `8ee00aafe3db312d6928922b6ac618a5fc275e61`), the same 17 vectors Stratum
//! vendors. The copy is never edited: [`vendored_files_match_the_manifest`]
//! fails if it drifts from `MANIFEST.sha256`.
//!
//! [`every_vector_passes_at_the_shipped_window`] presents each vector's
//! header once per expected outcome with a fresh `Nip98ReplayGuard`, at the
//! vector's clock and with the window this crate ships (the corpus names an
//! age limit of 60 s, which is the shipped one). [`which_windows_pass`]
//! records which windows the corpus allows: the past side must be exactly
//! 60 s; the corpus does not constrain the future side below 60 s.

#![cfg(all(feature = "nip98-replay", feature = "nip98-schnorr"))]

use serde::Deserialize;
use sha2::{Digest, Sha256};
use solid_pod_rs::auth::nip98::{self, MatchPolicy, Nip98Window};
use solid_pod_rs::auth::replay_guard::{Nip98GuardConfig, Nip98ReplayGuard};
use solid_pod_rs::auth::replay_store::ReplayError;
use solid_pod_rs::PodError;

const VECTORS: &[u8] = include_bytes!("vectors/nip98/vectors.json");
const README: &[u8] = include_bytes!("vectors/nip98/README.md");
const MANIFEST: &str = include_str!("vectors/nip98/MANIFEST.sha256");

#[derive(Deserialize)]
struct Corpus {
    contract: String,
    version: u32,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    case: String,
    authorization_header: String,
    request: Request,
    now: u64,
    max_age_secs: u64,
    expect: Vec<String>,
}

#[derive(Deserialize)]
struct Request {
    method: String,
    url: String,
    body_utf8: Option<String>,
}

fn corpus() -> Corpus {
    serde_json::from_slice(VECTORS).expect("vendored vectors.json parses")
}

/// The corpus's outcome code for a verifier error. The corpus fixes which
/// requests are accepted and refused, not the wording of an error.
fn code(e: &PodError) -> String {
    let PodError::Nip98(msg) = e else {
        return format!("unmapped: {e:?}");
    };
    let code = if msg.starts_with("URL mismatch") {
        "url_mismatch"
    } else if msg.starts_with("method mismatch") {
        "method_mismatch"
    } else if msg.starts_with("payload hash mismatch") {
        "payload_mismatch"
    } else if msg.starts_with("body provided but no payload tag") {
        "missing_payload_tag"
    } else if msg.starts_with("timestamp outside tolerance") {
        "timestamp_expired"
    } else if msg.starts_with("event id mismatch") || msg.starts_with("schnorr verify") {
        "invalid_signature"
    } else if msg.starts_with("wrong kind") {
        "wrong_kind"
    } else {
        return format!("unmapped: {msg}");
    };
    code.to_owned()
}

/// Present one vector once per expected outcome against a fresh guard with
/// `window`, returning the outcome codes in order.
fn run(vector: &Vector, window: Nip98Window) -> Vec<String> {
    let mut cfg = Nip98GuardConfig::default();
    cfg.window = window;
    let guard = Nip98ReplayGuard::new(cfg);
    let body = vector.request.body_utf8.as_deref().map(str::as_bytes);
    let client = Some(std::net::IpAddr::from([192, 0, 2, 1]));
    vector
        .expect
        .iter()
        .map(|_| {
            match nip98::verify_at_with_window(
                &vector.authorization_header,
                &vector.request.url,
                &vector.request.method,
                body,
                vector.now,
                MatchPolicy::Strict,
                guard.window(),
            ) {
                Err(e) => code(&e),
                Ok(v) => match guard.admit(&v, client, vector.now) {
                    Ok(()) => "ok".into(),
                    Err(ReplayError::Replayed { .. }) => "replayed".into(),
                    Err(e) => format!("unmapped: {e:?}"),
                },
            }
        })
        .collect()
}

#[test]
fn vendored_files_match_the_manifest() {
    let mut checked = Vec::new();
    for line in MANIFEST.lines().filter(|line| !line.trim().is_empty()) {
        let (digest, name) = line
            .split_once("  ")
            .expect("manifest lines are `<sha256>  <file>`");
        let bytes = match name {
            "vectors.json" => VECTORS,
            "README.md" => README,
            other => panic!("the manifest names {other}, which is not vendored"),
        };
        assert_eq!(
            hex::encode(Sha256::digest(bytes)),
            digest,
            "{name} differs from the manifest: re-vendor it, do not edit it"
        );
        checked.push(name);
    }
    checked.sort_unstable();
    assert_eq!(checked, ["README.md", "vectors.json"]);
}

#[test]
fn every_vector_passes_at_the_shipped_window() {
    let corpus = corpus();
    assert_eq!(corpus.contract, "nip98-conformance");
    assert_eq!(corpus.version, 1);
    assert_eq!(corpus.vectors.len(), 17);
    let shipped = Nip98GuardConfig::default().window;
    assert_eq!(shipped, Nip98Window::DEFAULT);
    let mut failures = Vec::new();
    for v in &corpus.vectors {
        assert_eq!(v.max_age_secs, shipped.max_age_secs, "{}", v.case);
        let got = run(v, shipped);
        if got != v.expect {
            failures.push(format!(
                "{}: expected {:?}, got {:?}",
                v.case, v.expect, got
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Which windows keep all 17 vectors passing: the past side exactly 60 s
/// (`age-at-limit` accepts an event 60 s old, `age-expired` refuses 61 s),
/// and any future side up to 60 s (`age-future` refuses 61 s ahead; no vector
/// is dated ahead and accepted).
#[test]
fn which_windows_pass() {
    let corpus = corpus();
    let passes = |w: Nip98Window| corpus.vectors.iter().all(|v| run(v, w) == v.expect);
    for future in [0, 5, 30, 60] {
        assert!(passes(Nip98Window::new(60, future)), "60/{future}");
    }
    for age in [1, 30, 59] {
        assert!(!passes(Nip98Window::new(age, 60)), "{age}/60 should fail");
    }
}
