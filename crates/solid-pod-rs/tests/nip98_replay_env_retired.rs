//! Review r11 (2026-12-21), finding 4: `SOLID_POD_NIP98_REPLAY_MAX_SIZE` sized
//! the old store, which refused when full; on `06666fd` it silently became
//! the guard's global bound. It is retired (ignored, with a warning), the
//! bound has a new name, and a bound too small for the partition caps is
//! raised to `8 × max_per_network` (and at least `max_per_address`), with a
//! warning. One test, in its own binary, because it sets process environment
//! variables.

#![cfg(feature = "nip98-replay")]

use solid_pod_rs::auth::replay_guard::{
    Nip98GuardConfig, DEFAULT_MAX_ENTRIES, ENV_LEGACY_MAX_SIZE, ENV_MAX_ENTRIES,
    ENV_MAX_PER_ADDRESS, ENV_MAX_PER_NETWORK,
};

#[test]
fn r11_f4_the_old_capacity_variable_is_ignored_and_the_bound_has_a_floor() {
    std::env::set_var(ENV_LEGACY_MAX_SIZE, "1000");
    assert_eq!(
        Nip98GuardConfig::from_env().max_entries,
        DEFAULT_MAX_ENTRIES,
        "the retired variable is ignored"
    );

    std::env::set_var(ENV_MAX_ENTRIES, "1000");
    let cfg = Nip98GuardConfig::from_env();
    assert_eq!(
        cfg.max_entries,
        8 * cfg.max_per_network,
        "raised to the floor"
    );

    std::env::set_var(ENV_MAX_PER_NETWORK, "100");
    std::env::set_var(ENV_MAX_PER_ADDRESS, "50");
    assert_eq!(
        Nip98GuardConfig::from_env().max_entries,
        1_000,
        "above the floor"
    );

    std::env::set_var(ENV_MAX_PER_ADDRESS, "5000");
    assert_eq!(
        Nip98GuardConfig::from_env().max_entries,
        5_000,
        "never below the per-address cap"
    );
    for v in [
        ENV_LEGACY_MAX_SIZE,
        ENV_MAX_ENTRIES,
        ENV_MAX_PER_ADDRESS,
        ENV_MAX_PER_NETWORK,
    ] {
        std::env::remove_var(v);
    }
}
