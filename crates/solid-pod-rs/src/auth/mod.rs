//! Authentication modules.
//!
//! Phase 1 ships NIP-98 structural verification (tag layout,
//! URL/method/payload match, timestamp tolerance). Schnorr signature
//! verification is the `nip98-schnorr` feature on [`nip98`]. Sprint 11
//! adds [`self_signed`] — the Controlled Identifier verifier abstraction
//! (row 152) used to fan out across did:key, NIP-98, did:nostr, etc.

pub mod htu;
pub mod nip98;
pub mod self_signed;

/// The `ReplayStore` seam (ADR-060 Decision 2): the single-use-nonce contract
/// extracted from the reference cache so every tier consumes one named
/// semantics rather than re-deriving replay handling. Carries no runtime
/// dependency, so the pure-logic `core` surface (wasm32 / CF-Workers) can
/// depend on it and supply its own implementor.
pub mod replay_store;

/// NIP-98 single-use replay guard (F3), the reference [`replay_store::ReplayStore`]
/// implementor. Gated behind `nip98-replay`; the native single-process pod
/// tier wires it into every request so a captured token cannot be replayed
/// within the ~120s tolerance window.
#[cfg(feature = "nip98-replay")]
pub mod replay;

/// The partitioned NIP-98 replay guard (SP-NIP98-REPLAY-FILL): per signing
/// key, per client address and per client network, so one party's volume
/// cannot refuse another's logins; ids kept only while their event verifies.
/// What the server, the forge and the git bridge use. Gated behind
/// `nip98-replay`.
#[cfg(feature = "nip98-replay")]
pub mod replay_guard;

#[cfg(feature = "lws-cid")]
pub mod lws_cid;
