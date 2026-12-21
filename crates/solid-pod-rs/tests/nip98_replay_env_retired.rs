//! First independent review (2026-12-21), finding 4: `SOLID_POD_NIP98_REPLAY_MAX_SIZE` sized
//! the old store, which refused when full; on `06666fd` it silently became
//! the guard's global bound. It is retired (ignored, with a warning) and the
//! bound has a new name. Second independent review, finding 4: the bound is never raised to
//! fit the caps (that made it unbounded by configuration); the caps are
//! lowered to fit the bound instead. One test, in its own binary, because it
//! sets process environment variables.

#![cfg(feature = "nip98-replay")]

use solid_pod_rs::auth::replay_guard::{
    Nip98GuardConfig, DEFAULT_MAX_ENTRIES, ENV_LEGACY_MAX_SIZE, ENV_MAX_ENTRIES,
    ENV_MAX_PER_ADDRESS, ENV_MAX_PER_NETWORK,
};

#[test]
fn the_old_capacity_variable_is_ignored_and_the_caps_fit_the_bound() {
    std::env::set_var(ENV_LEGACY_MAX_SIZE, "1000");
    assert_eq!(
        Nip98GuardConfig::from_env().max_entries,
        DEFAULT_MAX_ENTRIES,
        "the retired variable is ignored"
    );

    std::env::set_var(ENV_MAX_ENTRIES, "1000");
    let cfg = Nip98GuardConfig::from_env();
    assert_eq!(cfg.max_entries, 1_000, "the bound is what was set");
    assert_eq!(cfg.max_per_network, 125, "per-network lowered to 1000 / 8");
    assert_eq!(cfg.max_per_address, 125, "per-address at most per-network");

    std::env::set_var(ENV_MAX_PER_NETWORK, "100");
    std::env::set_var(ENV_MAX_PER_ADDRESS, "50");
    let cfg = Nip98GuardConfig::from_env();
    assert_eq!(
        (cfg.max_entries, cfg.max_per_network, cfg.max_per_address),
        (1_000, 100, 50),
        "caps that fit are kept"
    );

    std::env::set_var(ENV_MAX_PER_ADDRESS, "5000");
    let cfg = Nip98GuardConfig::from_env();
    assert_eq!(
        (cfg.max_entries, cfg.max_per_address),
        (1_000, 100),
        "a per-address cap above the per-network cap is lowered, the bound kept"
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
