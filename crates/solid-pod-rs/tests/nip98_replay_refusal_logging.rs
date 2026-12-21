//! Gate review of 21 December 2026, findings 1 and 4: a refusal because the
//! event's window had passed was logged by the server once per request
//! (unbounded while a clock fault lasts), and a refusal because the event
//! predated the guard's start was not logged at all. The guard logs both
//! itself, at most once a minute per kind, with a running count, as it does
//! for a full partition.

#![cfg(feature = "nip98-replay")]

use std::io::Write;
use std::sync::{Arc, Mutex};

use solid_pod_rs::auth::nip98::Nip98Verified;
use solid_pod_rs::auth::replay_guard::{
    ClientOrigin, Nip98GuardConfig, Nip98ReplayGuard, ReplayError, ReplayScope,
};

const T0: u64 = 1_800_000_000;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn captured(f: impl FnOnce()) -> String {
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    log
}

fn event(id: &str, created_at: u64) -> Nip98Verified {
    Nip98Verified {
        pubkey: format!("{id:0>64}"),
        url: "https://pod.example/private".into(),
        method: "GET".into(),
        payload_hash: None,
        created_at,
        event_id: format!("{id:0>64}"),
    }
}

fn client() -> ClientOrigin {
    ClientOrigin::Address("192.0.2.10".parse().unwrap())
}

#[test]
fn window_refusals_are_logged_once_a_minute_with_a_count() {
    let guard = Nip98ReplayGuard::default();
    guard.admit_origin(&event("v", T0), client(), T0).unwrap();
    // The clock runs an hour ahead for one request, which forgets the id,
    // then is corrected.
    guard
        .admit_origin(&event("f", T0 + 3_600), client(), T0 + 3_600)
        .unwrap();
    let log = captured(|| {
        for n in 0..100 {
            let r = guard.admit_origin(&event(&format!("w{n}"), T0), client(), T0 + 10);
            assert!(matches!(r, Err(ReplayError::WindowPassed { .. })), "{r:?}");
        }
    });
    let lines: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("window has passed"))
        .collect();
    assert_eq!(lines.len(), 1, "one line, not one per request:\n{log}");
    assert!(lines[0].contains("refusals_total=1"), "{log}");
    assert_eq!(guard.stats().window_refusals, 100);
}

#[test]
fn restart_refusals_are_logged_once_a_minute_with_a_count() {
    let guard = Nip98ReplayGuard::with_start(Nip98GuardConfig::default(), T0);
    let log = captured(|| {
        for n in 0..50 {
            let r = guard.admit_origin(&event(&format!("r{n}"), T0 - 5), client(), T0 + 1);
            assert!(
                matches!(
                    r,
                    Err(ReplayError::RateLimited {
                        scope: ReplayScope::Restart,
                        ..
                    })
                ),
                "{r:?}"
            );
        }
    });
    let lines: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("dated before this server started"))
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "one line, not none and not one per request:\n{log}"
    );
    assert!(lines[0].contains("refusals_total=1"), "{log}");
    assert_eq!(guard.stats().restart_refusals, 50);
}
