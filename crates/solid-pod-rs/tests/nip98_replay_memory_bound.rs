//! Second independent review (2026-12-21), finding 4: at `8302324`, `Nip98GuardConfig::from_env`
//! raised the global bound (`max_entries`) to 8 × the per-network cap and to
//! at least the per-address cap, so raising a cap silently raised the memory
//! bound, or removed it:
//!
//! * `SOLID_POD_NIP98_REPLAY_MAX_PER_NETWORK=1000000` gave 8,000,000 entries
//!   (about 9 GiB at the measured 1,207 bytes per id);
//! * `MAX_PER_NETWORK = usize::MAX / 2` gave `usize::MAX` (no bound);
//! * `MAX_PER_ADDRESS=100000` gave 100,000 entries.
//!
//! Now the bound is what the operator set (or the default) and is never
//! raised; the per-network cap is lowered to `max_entries / 8` and the
//! per-address cap to at most the per-network cap. One test, in its own
//! binary, because it sets process environment variables.

#![cfg(feature = "nip98-replay")]

use solid_pod_rs::auth::replay_guard::{
    Nip98GuardConfig, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_PER_ADDRESS, ENV_MAX_PER_ADDRESS,
    ENV_MAX_PER_NETWORK,
};

#[test]
fn raising_a_cap_never_raises_the_memory_bound() {
    // The reviewer's first configuration.
    std::env::set_var(ENV_MAX_PER_NETWORK, "1000000");
    let cfg = Nip98GuardConfig::from_env();
    assert_eq!(cfg.max_entries, DEFAULT_MAX_ENTRIES, "bound unchanged");
    assert_eq!(
        cfg.max_per_network,
        DEFAULT_MAX_ENTRIES / 8,
        "per-network cap lowered to max_entries / 8"
    );
    assert_eq!(cfg.max_per_address, DEFAULT_MAX_PER_ADDRESS);

    // The second: a cap that, multiplied by 8, saturates.
    std::env::set_var(ENV_MAX_PER_NETWORK, (usize::MAX / 2).to_string());
    let cfg = Nip98GuardConfig::from_env();
    assert_eq!(cfg.max_entries, DEFAULT_MAX_ENTRIES, "still bounded");
    assert_eq!(cfg.max_per_network, DEFAULT_MAX_ENTRIES / 8);
    std::env::remove_var(ENV_MAX_PER_NETWORK);

    // The third: a per-address cap above the per-network cap.
    std::env::set_var(ENV_MAX_PER_ADDRESS, "100000");
    let cfg = Nip98GuardConfig::from_env();
    assert_eq!(cfg.max_entries, DEFAULT_MAX_ENTRIES, "bound unchanged");
    assert_eq!(
        cfg.max_per_address, cfg.max_per_network,
        "per-address cap lowered to the per-network cap"
    );
    assert_eq!(cfg.max_per_address, DEFAULT_MAX_ENTRIES / 8);
    std::env::remove_var(ENV_MAX_PER_ADDRESS);
}
