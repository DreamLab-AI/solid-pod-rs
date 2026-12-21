//! Independent review of 21 December 2026, finding 2: the binary started
//! with `JSS_NIP98_PROXY_PEERS=0.0.0.0/0`, which exempts every client from
//! the NIP-98 replay guard's per-address and per-network limits. It must
//! refuse to start (exit status 2) with a message naming the entry, before
//! it binds a port.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn start_with_proxy_peers(peers: &str) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_solid-pod-rs-server"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("JSS_STORAGE_TYPE", "memory")
        .env("JSS_NIP98_PROXY_PEERS", peers)
        .args(["--host", "127.0.0.1", "--port", "0"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run binary");
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
    }
    (status.and_then(|s| s.code()), stderr)
}

#[test]
fn the_server_refuses_to_start_when_a_named_proxy_covers_every_address() {
    for entry in ["0.0.0.0/0", "::/0", "::ffff:0:0/96"] {
        let (code, stderr) = start_with_proxy_peers(&format!("10.0.0.1,{entry}"));
        assert_eq!(
            code,
            Some(2),
            "{entry}: exit status 2, not a running server; stderr: {stderr}"
        );
        assert!(
            stderr.contains(entry),
            "{entry}: the message names it: {stderr}"
        );
    }
}
