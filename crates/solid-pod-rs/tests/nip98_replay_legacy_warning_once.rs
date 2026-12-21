//! Second independent review (2026-12-21), item 5 (the first review's finding 8): the warning for a
//! retired variable (`SOLID_POD_NIP98_REPLAY_MAX_SIZE`, `…_TTL_SECS`) was
//! logged every time the configuration was read; the server, the forge and
//! the git bridge each read it, so the reviewer saw two "ignored" lines at
//! start-up. It is logged once per process. One test, in its own binary,
//! because it sets process environment variables.

#![cfg(feature = "nip98-replay")]

use std::io::Write;
use std::sync::{Arc, Mutex};

use solid_pod_rs::auth::replay_guard::{Nip98GuardConfig, ENV_LEGACY_MAX_SIZE};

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

#[test]
fn the_retired_variable_warning_is_logged_once_per_process() {
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    std::env::set_var(ENV_LEGACY_MAX_SIZE, "1000");
    tracing::subscriber::with_default(subscriber, || {
        for _ in 0..3 {
            let _ = Nip98GuardConfig::from_env();
        }
    });
    std::env::remove_var(ENV_LEGACY_MAX_SIZE);
    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert_eq!(
        log.matches(ENV_LEGACY_MAX_SIZE).count(),
        1,
        "logged once, not per read:\n{log}"
    );
}
