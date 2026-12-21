//! Independent review of 21 December 2026, finding 1: refusing every event
//! whose window ended before the latest time the guard had seen turned a
//! server clock that ran an hour ahead into about 3,530 s of refusals of
//! every honest NIP-98 request after the clock was corrected. The guard now
//! refuses only events whose window ends where it has forgotten ids, so the
//! refusal after a correction is bounded (at most about 120 s) whatever the
//! size of the step, and an id is still never accepted twice.

#![cfg(feature = "nip98-replay")]

use solid_pod_rs::auth::nip98::{Nip98Verified, Nip98Window};
use solid_pod_rs::auth::replay_guard::{ClientOrigin, Nip98ReplayGuard, ReplayError};

const T0: u64 = 1_800_000_000;
const STEP: u64 = 3_600;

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

fn client(n: u8) -> ClientOrigin {
    ClientOrigin::Address(format!("192.0.2.{n}").parse().unwrap())
}

/// The worst case the review measured, made harder: before the step an
/// on-time event and one dated a full window ahead are admitted; during an
/// hour-long forward step an attacker who reads the server's `Date` gets one
/// event dated a window back admitted, then a second request a second later
/// purges it; then the clock is corrected.
fn step_forward_then_correct(guard: &Nip98ReplayGuard) -> (Nip98Verified, Nip98Verified) {
    let victim = event("a", T0);
    guard.admit_origin(&victim, client(1), T0).unwrap();
    guard
        .admit_origin(&event("ahead", T0 + 60), client(2), T0)
        .unwrap();
    let forward = event("fwd", T0 + STEP - 60);
    guard.admit_origin(&forward, client(3), T0 + STEP).unwrap();
    guard
        .admit_origin(&event("fwd2", T0 + STEP + 1), client(3), T0 + STEP + 1)
        .unwrap();
    assert_eq!(guard.len(), 1, "only the last forward event is still held");
    (victim, forward)
}

#[test]
fn after_a_one_hour_forward_step_honest_events_are_admitted_again_within_120_s() {
    let guard = Nip98ReplayGuard::default();
    step_forward_then_correct(&guard);
    // The clock is corrected to T0 + 10; an honest on-time client signs one
    // event a second.
    let corrected = T0 + 10;
    let first_admitted = (0..STEP)
        .map(|k| corrected + k)
        .find(|&t| {
            guard
                .admit_origin(&event(&format!("h{t}"), t), client(9), t)
                .is_ok()
        })
        .expect("an honest event is admitted again");
    assert!(
        first_admitted - corrected <= 120,
        "refused for {} s after the correction",
        first_admitted - corrected
    );
    // A client whose clock lags 59 s is admitted within the bound too.
    let lagging = (first_admitted..first_admitted + 200)
        .find(|&t| {
            guard
                .admit_origin(&event(&format!("l{t}"), t - 59), client(10), t)
                .is_ok()
        })
        .unwrap();
    assert!(
        lagging - corrected <= 120,
        "lagging client: {}",
        lagging - corrected
    );
}

#[test]
fn an_event_admitted_before_the_step_is_never_admitted_again_at_any_later_reading() {
    let guard = Nip98ReplayGuard::default();
    let (victim, forward) = step_forward_then_correct(&guard);
    let window = Nip98Window::DEFAULT;
    // Every reading at which either event verifies, in increasing order from
    // the correction, then again through the forward period, then back once
    // more: every presentation is refused.
    let readings = (T0 - 60..=T0 + 60)
        .chain(T0 + STEP - 130..=T0 + STEP + 5)
        .chain(T0 - 60..=T0 + 60);
    let mut checked = 0;
    for now in readings {
        for (name, e) in [("victim", &victim), ("forward", &forward)] {
            if window.accepts(e.created_at, now) {
                checked += 1;
                let r = guard.admit_origin(e, client(7), now);
                assert!(
                    matches!(
                        r,
                        Err(ReplayError::Replayed { .. } | ReplayError::WindowPassed { .. })
                    ),
                    "{name} admitted again at T0 + {}: {r:?}",
                    now as i64 - T0 as i64
                );
            }
        }
    }
    assert!(
        checked > 300,
        "both events were presented across their windows"
    );
}

/// Seconds from the correction until an honest on-time client, signing one
/// event a second, is first admitted.
fn outage_after_correction(guard: &Nip98ReplayGuard, corrected: u64, horizon: u64) -> u64 {
    (0..horizon)
        .map(|k| corrected + k)
        .find(|&t| {
            guard
                .admit_origin(&event(&format!("h{t}"), t), client(9), t)
                .is_ok()
        })
        .map_or(horizon, |t| t - corrected)
}

/// An independent review found that about 64 requests sent while the clock
/// ran ahead brought the long refusal back: each left an isolated forgotten
/// window end, the 65th range forced a join, and the join filled the gap the
/// step had left because that gap lay behind the (wrong) reading. The first
/// honest event was then admitted 3,591 s after the correction.
#[test]
fn requests_sent_while_the_clock_is_ahead_cannot_bring_the_long_refusal_back() {
    for (step, forward_events) in [(STEP, 64_u64), (STEP, 70), (STEP, 150), (86_400, 70)] {
        let guard = Nip98ReplayGuard::default();
        // Steady honest traffic before the step.
        for t in T0 - 600..=T0 {
            guard
                .admit_origin(&event(&format!("p{t}"), t), client(1), t)
                .unwrap();
        }
        // The clock jumps ahead; requests dated at the reading, two seconds
        // apart, each leave a separate forgotten window end once purged.
        let ahead = T0 + step;
        for k in 0..forward_events {
            let t = ahead + 2 * k;
            guard
                .admit_origin(&event(&format!("f{step}-{k}"), t), client(3), t)
                .unwrap();
        }
        guard.purge_expired(ahead + 2 * forward_events + 61);
        let outage = outage_after_correction(&guard, T0 + 10, step + 600);
        assert!(
            outage <= 120,
            "a {step} s step with {forward_events} requests during it: refused for {outage} s after the correction"
        );
    }
}

/// The same without any attacker: a quiet pod (one request every five
/// seconds) whose clock ran ahead for 400 s or 600 s was refused for about
/// the size of the step after the correction.
#[test]
fn sparse_honest_traffic_during_a_forward_period_does_not_bring_it_back_either() {
    for forward_period in [400_u64, 600] {
        let guard = Nip98ReplayGuard::default();
        for t in (T0 - 3_600..=T0).step_by(5) {
            guard
                .admit_origin(&event(&format!("p{t}"), t), client(1), t)
                .unwrap();
        }
        let ahead = T0 + STEP;
        for t in (ahead..=ahead + forward_period).step_by(5) {
            guard
                .admit_origin(&event(&format!("q{forward_period}-{t}"), t), client(1), t)
                .unwrap();
        }
        guard.purge_expired(ahead + forward_period + 61);
        let outage = outage_after_correction(&guard, T0 + 10, STEP + 1_200);
        assert!(
            outage <= 120,
            "a forward period of {forward_period} s: refused for {outage} s after the correction"
        );
    }
}
