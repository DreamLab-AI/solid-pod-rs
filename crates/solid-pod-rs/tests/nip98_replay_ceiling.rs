//! Second independent review (2026-12-21), finding 4: the global bound has a hard ceiling,
//! [`MAX_ENTRIES_CEILING`] (1,048,576 live ids: about 1.2 GiB at the 1,207
//! bytes per id the review measured for the worst case). Above it
//! `Nip98GuardConfig::try_from_env` is an error, and the server refuses to
//! start; the infallible `from_env` used by library embedders holds the
//! ceiling instead. One test, in its own binary, because it sets process
//! environment variables.

#![cfg(feature = "nip98-replay")]

use solid_pod_rs::auth::replay_guard::{
    GuardConfigError, Nip98GuardConfig, ENV_MAX_ENTRIES, MAX_ENTRIES_CEILING,
};

#[test]
fn a_bound_above_the_ceiling_is_refused() {
    std::env::set_var(ENV_MAX_ENTRIES, (MAX_ENTRIES_CEILING + 1).to_string());
    match Nip98GuardConfig::try_from_env() {
        Err(GuardConfigError::AboveCeiling { configured }) => {
            assert_eq!(configured, MAX_ENTRIES_CEILING + 1);
        }
        other => panic!("expected AboveCeiling, got {other:?}"),
    }
    let held = Nip98GuardConfig::from_env();
    assert_eq!(held.max_entries, MAX_ENTRIES_CEILING, "from_env holds it");

    std::env::set_var(ENV_MAX_ENTRIES, MAX_ENTRIES_CEILING.to_string());
    let at = Nip98GuardConfig::try_from_env().expect("the ceiling itself is allowed");
    assert_eq!(at.max_entries, MAX_ENTRIES_CEILING);

    // A small bound stays as set; the caps are lowered to fit it.
    std::env::set_var(ENV_MAX_ENTRIES, "1000");
    let small = Nip98GuardConfig::try_from_env().unwrap();
    assert_eq!(small.max_entries, 1_000);
    assert_eq!(small.max_per_network, 125);
    assert_eq!(small.max_per_address, 125);
    std::env::remove_var(ENV_MAX_ENTRIES);
}
