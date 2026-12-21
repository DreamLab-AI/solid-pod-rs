//! Partitioned NIP-98 replay guard (SP-NIP98-REPLAY-FILL).
//!
//! # The rules every change is held to
//!
//! 1. **Replay protection must never be worse than the non-evicting store
//!    this guard replaced** ([`crate::auth::replay::Nip98ReplayCache`],
//!    ADR-2006: "an unexpired entry is never evicted") for any party that does
//!    not share the victim's exact client address. Availability improvements
//!    are welcome only within that. Where the two conflict, replay protection
//!    wins.
//! 2. **Every statement about what the guard guarantees must be true of the
//!    code in every deployment shape** tabulated under
//!    [Availability](#availability-by-deployment-shape), and where a shape is
//!    worse than the original store this documentation says so, with the
//!    number.
//!
//! The design is the coordinating agent's, under the owner's general
//! instruction of 2026-12-21; the owner did not choose it in their own words
//! and may reverse it.
//!
//! # What the guard is for
//!
//! A NIP-98 event authorises one HTTP request. The verifier proves the event
//! is signed, for this URL and method, and inside the
//! [`Nip98Window`](crate::auth::nip98::Nip98Window); it keeps no state, so a
//! captured `Authorization` header could be presented again until it leaves
//! the window. The guard remembers each accepted event id until the event can
//! no longer be admitted, and refuses a second sighting. For a `GET` of a
//! private resource a replay would hand the attacker the private body; for a
//! write it would repeat the write.
//!
//! # Partitions
//!
//! Its predecessor is one bounded store shared by everyone: about 82 valid
//! signed events a second from fresh keys (any key may sign, about 15,000 a
//! second on one core) kept its default store full, and a full store refused
//! every NIP-98 login. The guard keeps the accounting in partitions, so one
//! party's volume first exhausts its own share:
//!
//! * **per signing key** ([`Nip98GuardConfig::max_per_key`](crate::auth::replay_guard::Nip98GuardConfig::max_per_key)):
//!   only the holder of a key can add ids under it, and a replay of someone
//!   else's event is refused before it takes a slot. Against a flood from
//!   fresh keys it does nothing;
//! * **per client address** ([`Nip98GuardConfig::max_per_address`](crate::auth::replay_guard::Nip98GuardConfig::max_per_address):
//!   an IPv4 address or an IPv6 /64) and **per client network**
//!   ([`Nip98GuardConfig::max_per_network`](crate::auth::replay_guard::Nip98GuardConfig::max_per_network):
//!   an IPv4 /24 or an IPv6 /48).
//!
//! Where the client address comes from is a [`ClientOrigin`](crate::auth::replay_guard::ClientOrigin),
//! which a server derives with a [`PeerPolicy`](crate::auth::replay_guard::PeerPolicy):
//!
//! * [`ClientOrigin::Address`](crate::auth::replay_guard::ClientOrigin::Address):
//!   an address the server trusts (the socket peer, or the last forwarded
//!   entry behind a configured trusted proxy); all three partitions apply.
//! * [`ClientOrigin::Unknown`](crate::auth::replay_guard::ClientOrigin::Unknown):
//!   no address at all (library entry points that are given none). Every such
//!   caller counts as one address and one network, capped together at
//!   [`Nip98GuardConfig::max_unaddressed`](crate::auth::replay_guard::Nip98GuardConfig::max_unaddressed)
//!   (10,000, the original store's capacity).
//! * [`ClientOrigin::UnforwardedPeer`](crate::auth::replay_guard::ClientOrigin::UnforwardedPeer):
//!   the socket peer is a named proxy, or (by default) a loopback or private
//!   address, and no forwarding header is present: almost always a reverse
//!   proxy. Every client behind it would otherwise share one 2,048-id address
//!   partition (17 future-dated events a second lock everyone out). So the
//!   address and network partitions are **not** applied; the key partitions
//!   and the global bound are, **so one source behind it can hold the global
//!   bound alone**, at about 542 future-dated events a second.
//!
//! A full partition refuses only requests that fall in it, with
//! [`ReplayError::RateLimited`](crate::auth::replay_store::ReplayError::RateLimited)
//! (an HTTP server answers `429` with `Retry-After`); the global bound refuses
//! everyone.
//!
//! # How long an id is kept, and what a clock step costs
//!
//! An event verifies while `created_at - max_future_secs <= now <= created_at
//! + max_age_secs`; its window ends at `created_at + max_age_secs`
//! ([`Nip98Window::valid_until`](crate::auth::nip98::Nip98Window::valid_until)).
//! The guard keeps an id until the clock reading it is given passes that
//! window end: about 60 s for a client whose clock is right, at most
//! `max_future_secs + max_age_secs` (120 s at the default ±60 s window) for
//! an event dated ahead. When it forgets an id it first records the id's
//! window end in a set of **forgotten window ends** (whole seconds, held as
//! at most 64 disjoint ranges). An event whose window end is in that set, or
//! before the reading, is refused
//! ([`ReplayError::WindowPassed`](crate::auth::replay_store::ReplayError::WindowPassed)).
//!
//! **Why an id is never accepted again after it was admitted, while its event
//! still verifies, whatever the clock does.** An admitted id is either still
//! held, and a second presentation is
//! [`ReplayError::Replayed`](crate::auth::replay_store::ReplayError::Replayed),
//! or it was forgotten, and its window end was put in the set before it was
//! dropped. The set never shrinks: adjacent seconds join one range, and past
//! 64 ranges the two closest are joined (a gap wholly behind the current
//! reading first), which only ever adds seconds. The window end is fixed by
//! the signed `created_at`, so a re-presented event has the same window end
//! and is refused at every later reading. Nothing here assumes readings only
//! go forward:
//!
//! * **forward, then back.** A reading `D` seconds ahead forgets every id
//!   whose window ended before it, recording those window ends (at most
//!   `T + 120` for ids admitted at true readings up to `T`). After the
//!   correction those events verify again, and are refused because their
//!   window ends are in the set. An id admitted during the forward period is
//!   held until the corrected clock passes its window end, so it stays a
//!   replay; if a later forward reading forgot it, its window end is in the
//!   set too.
//! * **back only.** Ids whose window had not ended at the earlier reading are
//!   still held; ids forgotten before the step are in the set.
//! * [`Nip98ReplayGuard::purge_expired`](crate::auth::replay_guard::Nip98ReplayGuard::purge_expired)
//!   given a later time is a forward reading, as above.
//!
//! **What a correction costs.** A client whose clock lags by `L` seconds (`0
//! <= L <= 60`) signing at reading `t` produces an event whose window ends at
//! `t - L + 60`, never before `t`. Forgotten window ends at or after `t` have
//! only two sources: ids admitted before the step (window ends at most `T +
//! 120`, `T` being the last reading before it), and ids both admitted and
//! forgotten during the forward period (window ends between its first and its
//! last reading). Ids forgotten after the correction have window ends before
//! the current reading. So, after a correction to a reading `t >= T`:
//!
//! * honest events are refused only while `t - L + 60 <= T + 120`: **at most
//!   `60 + L` seconds, so at most 120 s, after the last reading before the
//!   step, whatever its size**; at most `L` seconds when every event admitted
//!   before the step was on time, and only for events whose window end falls
//!   on a second where an id was forgotten. The rule this replaces refused
//!   every event for about `D - 60` seconds (3,530 s after a one-hour step).
//! * when the corrected clock reaches the forward period's readings again
//!   (about `D` seconds later), an honest event whose window end falls on a
//!   second where an id admitted in the forward period was forgotten is
//!   refused: **at most the length of the forward period**, and not at all if
//!   no such id was forgotten during it (a forward period shorter than the
//!   lives of the ids admitted in it).
//! * ids admitted during the forward period are held against their
//!   partitions and the global bound until the corrected clock passes their
//!   window ends (up to `D + 120` seconds); the replaced rule held them as
//!   long.
//! * the bound needs the 64 ranges to suffice. When more are needed the guard
//!   joins two: first any pair whose gap lies more than a day behind the
//!   reading, otherwise the pair with the narrowest gap. The gap a step of
//!   `D` leaves is therefore filled (and the refusal then lasts about `D`,
//!   as under the replaced rule) only if 63 other gaps within the last day
//!   are each wider than `D`, which needs forgotten window ends spread over
//!   more than `63 * D`; or if the step itself is longer than a day. Short
//!   of that, requests sent while the clock is ahead, by anyone, cannot
//!   bring the long refusal back.
//! * an attacker who sends requests while the clock is ahead plants
//!   forgotten window ends in the forward period; when the corrected clock
//!   reaches those times an honest event whose window end falls on one is
//!   refused and a retry a second later succeeds.
//!
//! A restart clears the set (and every held id; see the restart rule below).
//! The refusals are counted
//! ([`Nip98GuardStats::window_refusals`](crate::auth::replay_guard::Nip98GuardStats::window_refusals))
//! and logged at most once per
//! [`GUARD_WARNING_INTERVAL`](crate::auth::replay_guard::GUARD_WARNING_INTERVAL).
//!
//! # The global bound: refuse, never evict
//!
//! [`Nip98GuardConfig::max_entries`](crate::auth::replay_guard::Nip98GuardConfig::max_entries)
//! bounds memory whatever the number of keys and addresses; configuration
//! never raises it, and above
//! [`MAX_ENTRIES_CEILING`](crate::auth::replay_guard::MAX_ENTRIES_CEILING) the
//! server refuses to start. When it is reached the guard drops expired ids;
//! if every id is still live it **refuses the new id** with
//! `RateLimited { scope: Global, .. }` and evicts nothing, exactly as ADR-2006
//! requires of a replay store. A live id is never forgotten, so no flood of
//! any size, from any number of addresses, can make an admitted event
//! replayable. Who pays: while a flood holds the bound, **first-time and idle
//! users** pay in availability (new credentials are refused `429`), and how
//! many sources that takes depends on the deployment (below).
//!
//! An earlier revision evicted a live id at the bound (the one nearest expiry
//! in the fullest network). The first independent review (2026-12-21) showed that
//! made a victim's live id replayable with 37 addresses when 5 sit inside the
//! victim's /24, with 132 IPv6 /48s against a victim behind a large NAT, and
//! by one host on the entry points with no address. With eviction, **people
//! whose requests were captured** (logs, TLS-terminating middleboxes, shared
//! machines) pay in confidentiality. No eviction order closes the NAT case,
//! because every id at the victim's address is honest and that address is the
//! fullest by every measure. The tests in `tests/nip98_replay_eviction_attacks.rs`
//! keep those attacks closed.
//!
//! # Availability by deployment shape
//!
//! Lockout cost: the rate of valid signed events (fresh keys, dated 60 s
//! ahead, so each id lives 121 s) at which honest NIP-98 requests start being
//! refused; an attacker sending its quota at the start of each second refuses
//! about all of them at that rate. The original store held 10,000 ids for
//! 122 s: **82 a second, one source, in every shape**. Figures at the default
//! sizes, from the two independent reviews and this crate's tests.
//!
//! | Deployment shape | Original | Now, defaults | Now, with the settings | Who can cause it now |
//! |---|---|---|---|---|
//! | Directly exposed | 82/s | 542/s, needing ≥ 32 addresses in ≥ 8 networks; 17/s locks out one address, 68/s one /24 or /48 | same | everyone: a multi-network attacker; one address or network: anyone sharing it |
//! | Proxy with `--trust-proxy`, writing real addresses | 82/s | as directly exposed | same | as directly exposed |
//! | **Trusted proxy writing `unknown` or obfuscated entries** | 82/s | **17/s, one source: WORSE** (each request is the proxy's address) | same until the proxy writes real addresses | any client |
//! | Loopback or private proxy, untrusted | 82/s | 542/s, one source (honest capacity about 1,074/s) | named in `--nip98-proxy-peers`: same; `--nip98-local-clients` alone: **17/s, worse** | any client, unauthenticated |
//! | **Proxy on a public or `100.64.0.0/10` address, untrusted, unnamed** | 82/s | **17/s, one source: WORSE** | named: 542/s, one source; `--trust-proxy`: as directly exposed | any client |
//! | Clients on a private network, no proxy | 82/s | 542/s, one internal host, no isolation | `--nip98-local-clients`: as directly exposed | any internal host; with the setting, neighbours |
//! | Library caller with no address (deprecated entry points) | 82/s (git: no check, no lockout) | 82/s (git: a new lockout at 82/s) | the `*_from` forms: as directly exposed | any caller of that entry point |
//!
//! So "one party cannot lock every user out" is true only directly exposed or
//! behind a correctly trusted proxy. Elsewhere at the defaults one source can,
//! at about 542 a second instead of 82; in the two shapes marked WORSE, at 17
//! a second, until the operator acts.
//!
//! # Residual risks an operator accepts
//!
//! * Behind an unconfigured local proxy, a named proxy, or on a private
//!   network at the defaults, one unauthenticated source can refuse every
//!   NIP-98 request at about **542 events a second** for as long as it keeps
//!   sending; there is no per-address isolation there.
//! * Behind a proxy on a public or `100.64.0.0/10` address that is neither
//!   trusted nor named, or a trusted proxy writing unusable forwarded entries,
//!   one source does it at **17 a second**.
//! * Elsewhere, 32 addresses in 8 networks (cheap where IPv6 /48s are handed
//!   out freely) do it at about 542 a second; anyone sharing a client's exact
//!   public address (CGNAT puts tens to hundreds of subscribers on one) locks
//!   that client out at **17 a second** and can replay its git session tokens
//!   up to 31 times inside their window; anyone in the same /24 or /48 locks
//!   out the whole network at **68 a second** (on a mobile carrier numbering
//!   /64s out of shared /48s, possibly one subscriber). `Retry-After` reaches
//!   about 121 s while a partition is held full.
//! * State is per process. For one window after start, events dated more
//!   than a second before the start are refused
//!   ([`Nip98GuardConfig::refuse_before_start`](crate::auth::replay_guard::Nip98GuardConfig::refuse_before_start),
//!   scope `Restart`, logged at most once a minute with a count), so a
//!   restart grants no extra use of an event dated more than a second
//!   before it. An event captured before a restart and dated after, or
//!   within about a second before, the restart instant (a client clock
//!   running ahead, or an on-time event used in the last second before the
//!   restart) can still be used once more, and **every replica allows one
//!   use** of a captured event within its remaining window (at most 120 s).
//!   A client whose clock lags by `L` seconds is refused for about `L - 1`
//!   seconds after each start; one whose clock is right is never refused.
//! * Replay protection relies on the clock it is given: after a server clock
//!   that ran ahead is corrected, honest events can be refused for up to
//!   about 120 s, and again for at most the length of the forward period
//!   when the clock reaches it (see above); never the reverse.
//! * Everything depends on the proxy honestly writing the last
//!   `X-Forwarded-For` entry when `--trust-proxy` is on.
//! * Memory at the default bound: about 53 MiB for a fresh-key flood (about
//!   850 bytes per id) to 75 MiB in the worst case (about 1.2 KiB per id),
//!   against 1.4 MiB for the original store; released after a purge that
//!   leaves the maps mostly empty. About 1.2 GiB at the ceiling.
//!
//! # Git session tokens
//!
//! Stock git clients reuse one credential across the requests of a single
//! clone, fetch or push, so the git bridge signs method `*` and the
//! repository URL (`MatchPolicy::GitLenient`).
//! [`Nip98ReplayGuard::admit_session_origin`](crate::auth::replay_guard::Nip98ReplayGuard::admit_session_origin)
//! accepts such an event up to
//! [`Nip98GuardConfig::session_max_uses`](crate::auth::replay_guard::Nip98GuardConfig::session_max_uses)
//! times inside its window, and only from the origin of its first use: the
//! same IPv4 address or IPv6 /64 for an `Address`, the exact same socket peer
//! for an `UnforwardedPeer`, and only another caller with no address for
//! `Unknown` (so on that deprecated path any other unaddressed caller can
//! reuse it). A presentation from any other origin is a replay. Any event not
//! signed for method `*` is single-use there too.

#![cfg(feature = "nip98-replay")]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::nip98::{Nip98Verified, Nip98Window};
pub use super::replay_store::{ReplayError, ReplayScope};

/// Default [`Nip98GuardConfig::max_entries`]: 65,536 live ids in all. On-time
/// clients keep an id about 60 s, so this holds about 1,000 distinct NIP-98
/// requests a second before new ids are refused.
///
/// Memory at the bound, as measured by the second independent review of
/// 2026-12-21 with a counting allocator: about 850 bytes per live id for a
/// fresh-key flood from one source (53 MiB at 65,536), about 1.2 KiB per id
/// in the worst case, a distinct IPv6 /64 per id (75 MiB). Hash-map capacity
/// is released after a purge that leaves the guard mostly empty.
pub const DEFAULT_MAX_ENTRIES: usize = 65_536;

/// The largest [`Nip98GuardConfig::max_entries`] that
/// [`Nip98GuardConfig::try_from_env`] accepts: 1,048,576 live ids, 16 times
/// the default. At the review's worst-case 1,207 bytes per id that is about
/// 1.2 GiB, the most a single-process guard should hold on a small host;
/// a deployment that needs more is past what one process-local guard is for.
/// Above it the server refuses to start, and [`Nip98GuardConfig::from_env`]
/// holds the ceiling, with an error logged.
pub const MAX_ENTRIES_CEILING: usize = 1_048_576;

/// Default [`Nip98GuardConfig::max_per_key`]: 1,024 live ids per signing key,
/// about 17 requests a second sustained from one on-time client.
pub const DEFAULT_MAX_PER_KEY: usize = 1_024;

/// Default [`Nip98GuardConfig::max_per_address`]: 2,048 live ids per IPv4
/// address or IPv6 /64 (about 34 on-time requests a second).
pub const DEFAULT_MAX_PER_ADDRESS: usize = 2_048;

/// Default [`Nip98GuardConfig::max_per_network`]: 8,192 live ids per IPv4 /24
/// or IPv6 /48.
pub const DEFAULT_MAX_PER_NETWORK: usize = 8_192;

/// Default [`Nip98GuardConfig::max_unaddressed`]: 10,000 live ids shared by
/// every caller with no address ([`ClientOrigin::Unknown`]: the library
/// entry points that are given none). That is the capacity of the store this
/// guard replaced, so those callers keep its availability: about 82
/// future-dated events a second before anything is refused (164 on time).
pub const DEFAULT_MAX_UNADDRESSED: usize = 10_000;

/// Default [`Nip98GuardConfig::session_max_uses`]: a git `*` token may serve
/// 32 requests (discovery, then the protocol's POST rounds; real git uses 2
/// to 9).
pub const DEFAULT_SESSION_MAX_USES: u32 = 32;

/// How many networks, each at its cap, it must take to reach the global
/// bound: [`Nip98GuardConfig::from_env`] lowers
/// [`Nip98GuardConfig::max_per_network`] to `max_entries / 8` when it is
/// larger (and [`Nip98GuardConfig::max_per_address`] to at most the
/// per-network cap), with a warning naming the old and new values. The bound
/// itself is never raised, so it always bounds memory.
pub const MIN_NETWORKS_AT_BOUND: usize = 8;

/// Environment variable for [`Nip98GuardConfig::max_entries`].
pub const ENV_MAX_ENTRIES: &str = "SOLID_POD_NIP98_REPLAY_MAX_ENTRIES";
/// Environment variable for [`Nip98GuardConfig::max_per_key`].
pub const ENV_MAX_PER_KEY: &str = "SOLID_POD_NIP98_REPLAY_MAX_PER_KEY";
/// Environment variable for [`Nip98GuardConfig::max_per_address`].
pub const ENV_MAX_PER_ADDRESS: &str = "SOLID_POD_NIP98_REPLAY_MAX_PER_ADDRESS";
/// Environment variable for [`Nip98GuardConfig::max_per_network`].
pub const ENV_MAX_PER_NETWORK: &str = "SOLID_POD_NIP98_REPLAY_MAX_PER_NETWORK";
/// Environment variable for [`Nip98GuardConfig::max_unaddressed`].
pub const ENV_MAX_UNADDRESSED: &str = "SOLID_POD_NIP98_REPLAY_MAX_UNADDRESSED";
/// Environment variable for [`Nip98GuardConfig::refuse_before_start`]:
/// `false` (or `0`, `off`, `no`) turns it off; default on.
pub const ENV_REFUSE_BEFORE_START: &str = "SOLID_POD_NIP98_REPLAY_REFUSE_BEFORE_START";
/// Environment variable for [`Nip98GuardConfig::session_max_uses`].
pub const ENV_SESSION_MAX_USES: &str = "SOLID_POD_NIP98_REPLAY_SESSION_MAX_USES";
/// The predecessor's TTL variable. The guard derives how long to keep an id
/// from the [`Nip98Window`], so this is ignored, with a warning when set.
pub const ENV_LEGACY_TTL_SECS: &str = "SOLID_POD_NIP98_REPLAY_TTL_SECS";
/// The predecessor's capacity variable, retired: it sized a store that
/// refused when full, and reading it as the guard's global bound silently
/// changed its meaning. It is ignored, with a warning when set; use
/// [`ENV_MAX_ENTRIES`].
pub const ENV_LEGACY_MAX_SIZE: &str = "SOLID_POD_NIP98_REPLAY_MAX_SIZE";

/// Shortest interval between two warnings of the same kind (a partition
/// full, or the global bound reached): under a flood each would otherwise log
/// per request.
pub const GUARD_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// Where a request came from, as far as the guard's address and network
/// partitions are concerned (see the [module documentation](self)).
///
/// `From<Option<IpAddr>>` maps `Some` to [`Self::Address`] and `None` to
/// [`Self::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ClientOrigin {
    /// The client's address, as the server trusts it: the socket peer, or the
    /// last forwarded entry behind a configured trusted proxy. Never a
    /// forwarding header from an untrusted peer.
    Address(IpAddr),
    /// No address is known. All such callers count as one address and one
    /// network, capped together at [`Nip98GuardConfig::max_unaddressed`]
    /// (10,000 by default, the original store's capacity).
    Unknown,
    /// The socket peer is a proxy named by the operator
    /// ([`PeerPolicy::with_proxy`]), or a loopback or private address
    /// ([`is_local_peer`]) while that heuristic is on, and no trusted
    /// forwarded address is available: usually a reverse proxy. The address
    /// and network partitions are not applied; the key partitions and the
    /// global bound are, so one source can hold the global bound alone. A git
    /// session token first used from it is bound to this exact address.
    UnforwardedPeer(IpAddr),
}

impl From<Option<IpAddr>> for ClientOrigin {
    fn from(client: Option<IpAddr>) -> Self {
        client.map_or(Self::Unknown, Self::Address)
    }
}

impl From<IpAddr> for ClientOrigin {
    fn from(client: IpAddr) -> Self {
        Self::Address(client)
    }
}

impl ClientOrigin {
    /// The origin of a request whose socket peer is `peer` and whose trusted
    /// forwarded address (only when the server trusts its proxy, and only the
    /// entry that proxy wrote) is `forwarded`: the forwarded address when
    /// there is one; otherwise the peer, as
    /// [`Self::UnforwardedPeer`] when it is a loopback or private address.
    ///
    /// ```
    /// use solid_pod_rs::auth::replay_guard::ClientOrigin;
    ///
    /// let proxy = "127.0.0.1".parse().unwrap();
    /// let client = "203.0.113.7".parse().unwrap();
    /// assert_eq!(ClientOrigin::from_peer(Some(proxy), Some(client)), ClientOrigin::Address(client));
    /// assert_eq!(ClientOrigin::from_peer(Some(proxy), None), ClientOrigin::UnforwardedPeer(proxy));
    /// assert_eq!(ClientOrigin::from_peer(Some(client), None), ClientOrigin::Address(client));
    /// assert_eq!(ClientOrigin::from_peer(None, None), ClientOrigin::Unknown);
    /// ```
    ///
    /// This is [`PeerPolicy::origin`] with the default policy (no named
    /// proxies; loopback and private peers exempt).
    #[must_use]
    pub fn from_peer(peer: Option<IpAddr>, forwarded: Option<IpAddr>) -> Self {
        PeerPolicy::default().origin(peer, forwarded)
    }
}

/// The shortest IPv4 prefix [`PeerPolicy::with_proxy`] accepts: /16 (65,536
/// addresses, 256 of the guard's /24 networks). A trusted proxy is a host or
/// a small subnet; a wider prefix would exempt ordinary clients from the
/// per-address and per-network partitions (`0.0.0.0/0` exempts everyone).
pub const MIN_PROXY_PREFIX_V4: u8 = 16;

/// The shortest IPv6 prefix [`PeerPolicy::with_proxy`] accepts: /32. An
/// IPv4-mapped prefix (`::ffff:a.b.c.d/n`, `n >= 96`) is judged as the IPv4
/// prefix it maps to, so `::ffff:0:0/96` (all of IPv4) is refused.
pub const MIN_PROXY_PREFIX_V6: u8 = 32;

/// A [`PeerPolicy::with_proxy`] value that cannot name a proxy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidProxyPeer {
    /// Neither an IP address nor an address prefix (`192.0.2.1`,
    /// `100.64.0.0/16`, `fd00:1::/64`).
    #[error("not an IP address or address prefix: {0:?}")]
    NotAnAddress(String),
    /// A prefix wider than a small subnet: shorter than
    /// [`MIN_PROXY_PREFIX_V4`] for IPv4 (or an IPv4-mapped IPv6 prefix that
    /// maps to one), or than [`MIN_PROXY_PREFIX_V6`] for IPv6.
    #[error(
        "{entry:?} covers too wide a range to name as a proxy: a proxy is a host or a small \
         subnet, so the prefix must be /{min_prefix} or longer"
    )]
    TooBroad {
        /// The entry as given.
        entry: String,
        /// The shortest prefix length accepted for its address family.
        min_prefix: u8,
    },
}

/// How a request's socket peer is classified when it brings no usable
/// forwarded address (see [`ClientOrigin`]).
///
/// * **Named proxies** ([`Self::with_proxy`]): the operator's own reverse
///   proxies, as addresses or prefixes. A peer in the list with no forwarded
///   address is [`ClientOrigin::UnforwardedPeer`]: only the key partitions and
///   the global bound apply, whatever its address. This covers proxies the
///   private-range heuristic misses: on shared address space
///   (`100.64.0.0/10`, used by Kubernetes pod networks and Tailscale) or on a
///   public address (a cloud load balancer). Name the proxy's own address or
///   subnet, not the whole range: a prefix shorter than /16 (IPv4) or /32
///   (IPv6) is refused ([`InvalidProxyPeer::TooBroad`]), because it would
///   exempt ordinary clients from the per-address and per-network limits.
/// * **The private-range heuristic** (on by default): any other loopback or
///   private peer ([`is_local_peer`]) is treated the same way, because it is
///   almost always a proxy the server was not told about.
///   [`Self::partition_local_peers`] turns it off, so such peers get the
///   normal per-address and per-network partitions: for deployments whose
///   clients really connect from a private network (a LAN, VPC or campus).
///   With it off, a proxy on a private address that is not named collapses
///   every client behind it into one address partition again (2,048 ids:
///   17 future-dated events a second lock everyone out).
///
/// ```
/// use solid_pod_rs::auth::replay_guard::{ClientOrigin, PeerPolicy};
///
/// let policy = PeerPolicy::default()
///     .with_proxy("100.64.0.0/16").unwrap()
///     .partition_local_peers(true);
/// let k8s = "100.64.3.4".parse().unwrap();
/// let lan = "10.0.0.5".parse().unwrap();
/// assert_eq!(policy.origin(Some(k8s), None), ClientOrigin::UnforwardedPeer(k8s));
/// assert_eq!(policy.origin(Some(lan), None), ClientOrigin::Address(lan));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerPolicy {
    proxies: Vec<ipnet::IpNet>,
    partition_local_peers: bool,
}

impl PeerPolicy {
    /// Name one reverse proxy: an address (`10.0.0.1`, `::1`) or a prefix of
    /// at least [`MIN_PROXY_PREFIX_V4`] bits for IPv4 (`100.64.0.0/16`) or
    /// [`MIN_PROXY_PREFIX_V6`] bits for IPv6. IPv4-mapped IPv6 peers and
    /// prefixes are matched and judged as IPv4.
    ///
    /// # Errors
    ///
    /// [`InvalidProxyPeer::NotAnAddress`] when `entry` is neither an address
    /// nor a prefix; [`InvalidProxyPeer::TooBroad`] when the prefix is
    /// shorter than the minimum for its family.
    pub fn with_proxy(mut self, entry: &str) -> Result<Self, InvalidProxyPeer> {
        let entry = entry.trim();
        let net = entry
            .parse::<ipnet::IpNet>()
            .or_else(|_| entry.parse::<IpAddr>().map(ipnet::IpNet::from))
            .map_err(|_| InvalidProxyPeer::NotAnAddress(entry.to_string()))?;
        let net = match net {
            ipnet::IpNet::V6(v6) => match v6.addr().to_ipv4_mapped() {
                Some(v4) if v6.prefix_len() >= 96 => {
                    ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96).map_or(net, ipnet::IpNet::V4)
                }
                _ => net,
            },
            ipnet::IpNet::V4(_) => net,
        };
        let min_prefix = match net {
            ipnet::IpNet::V4(_) => MIN_PROXY_PREFIX_V4,
            ipnet::IpNet::V6(_) => MIN_PROXY_PREFIX_V6,
        };
        if net.prefix_len() < min_prefix {
            return Err(InvalidProxyPeer::TooBroad {
                entry: entry.to_string(),
                min_prefix,
            });
        }
        self.proxies.push(net.trunc());
        Ok(self)
    }

    /// Apply the normal per-address and per-network partitions to loopback
    /// and private peers that are not named proxies (default `false`: they
    /// are exempt). See the type documentation for who should set it.
    #[must_use]
    pub fn partition_local_peers(mut self, on: bool) -> Self {
        self.partition_local_peers = on;
        self
    }

    /// `true` when the local-peer heuristic is off.
    #[must_use]
    pub fn partitions_local_peers(&self) -> bool {
        self.partition_local_peers
    }

    /// `true` when at least one proxy is named.
    #[must_use]
    pub fn has_proxies(&self) -> bool {
        !self.proxies.is_empty()
    }

    /// The named proxies, as normalised prefixes (IPv4-mapped entries as
    /// IPv4), for logging what is exempt.
    #[must_use]
    pub fn proxies(&self) -> Vec<String> {
        self.proxies.iter().map(ToString::to_string).collect()
    }

    /// `true` when `peer` is a named proxy.
    #[must_use]
    pub fn names_proxy(&self, peer: IpAddr) -> bool {
        let peer = peer.to_canonical();
        self.proxies.iter().any(|n| n.contains(&peer))
    }

    /// The origin of a request whose socket peer is `peer` and whose trusted
    /// forwarded address is `forwarded` (only when the server trusts its
    /// proxy, and only an entry that is an address): the forwarded address
    /// when there is one; otherwise the peer, as
    /// [`ClientOrigin::UnforwardedPeer`] when it is a named proxy, or a
    /// loopback or private address while the heuristic is on.
    #[must_use]
    pub fn origin(&self, peer: Option<IpAddr>, forwarded: Option<IpAddr>) -> ClientOrigin {
        match (forwarded, peer) {
            (Some(f), _) => ClientOrigin::Address(f),
            (None, Some(p)) if self.names_proxy(p) => ClientOrigin::UnforwardedPeer(p),
            (None, Some(p)) if !self.partition_local_peers && is_local_peer(p) => {
                ClientOrigin::UnforwardedPeer(p)
            }
            (None, Some(p)) => ClientOrigin::Address(p),
            (None, None) => ClientOrigin::Unknown,
        }
    }
}

/// `true` for an address in shared address space (`100.64.0.0/10`, RFC
/// 6598): a carrier-grade NAT subscriber on the open internet, but also the
/// pod network of many Kubernetes installations and Tailscale's addresses,
/// where it is usually a proxy. Not exempted by [`is_local_peer`]; name such
/// a proxy with [`PeerPolicy::with_proxy`].
#[must_use]
pub fn is_shared_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let o = a.octets();
            o[0] == 100 && (o[1] & 0xc0) == 64
        }
        IpAddr::V6(_) => false,
    }
}

/// `true` for an address that a public client cannot have as its own on the
/// open internet, so a socket peer with it is a local process or a proxy:
/// loopback, unspecified, IPv4 private (RFC 1918) and link-local, IPv6
/// unique-local (`fc00::/7`) and link-local (`fe80::/10`). IPv4-mapped IPv6
/// is judged as IPv4. Shared address space (`100.64.0.0/10`, CGNAT) is not
/// included: there it is a subscriber's address.
///
/// ```
/// use solid_pod_rs::auth::replay_guard::is_local_peer;
///
/// assert!(is_local_peer("127.0.0.1".parse().unwrap()));
/// assert!(is_local_peer("10.1.2.3".parse().unwrap()));
/// assert!(is_local_peer("::ffff:192.168.0.9".parse().unwrap()));
/// assert!(is_local_peer("fd00::1".parse().unwrap()));
/// assert!(!is_local_peer("203.0.113.7".parse().unwrap()));
/// assert!(!is_local_peer("100.64.0.1".parse().unwrap()));
/// ```
#[must_use]
pub fn is_local_peer(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            a.is_loopback() || a.is_private() || a.is_link_local() || a.is_unspecified()
        }
        IpAddr::V6(a) => {
            let first = a.segments()[0];
            a.is_loopback()
                || a.is_unspecified()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Sizes and window of a [`Nip98ReplayGuard`].
///
/// Build it from [`Default`] or [`Self::from_env`] and set fields; every
/// count is raised to at least 1 when the guard is built.
///
/// ```
/// use solid_pod_rs::auth::replay_guard::{Nip98GuardConfig, Nip98ReplayGuard};
///
/// let mut cfg = Nip98GuardConfig::default();
/// cfg.max_per_key = 64;
/// let guard = Nip98ReplayGuard::new(cfg);
/// assert_eq!(guard.config().max_per_key, 64);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Nip98GuardConfig {
    /// The verification window; ids are kept until their event leaves it.
    pub window: Nip98Window,
    /// Hard bound on live ids in all ([`DEFAULT_MAX_ENTRIES`]); at the bound
    /// new ids are refused, never evicted.
    pub max_entries: usize,
    /// Live ids per signing key ([`DEFAULT_MAX_PER_KEY`]).
    pub max_per_key: usize,
    /// Live ids per IPv4 address or IPv6 /64 ([`DEFAULT_MAX_PER_ADDRESS`]).
    pub max_per_address: usize,
    /// Live ids per IPv4 /24 or IPv6 /48 ([`DEFAULT_MAX_PER_NETWORK`]).
    pub max_per_network: usize,
    /// Live ids shared by every caller with no address
    /// ([`DEFAULT_MAX_UNADDRESSED`]): they count as one address and one
    /// network with this cap instead of the per-address and per-network
    /// caps. Non-evicting, like every partition.
    pub max_unaddressed: usize,
    /// Uses of one git `*` session token ([`DEFAULT_SESSION_MAX_USES`]).
    pub session_max_uses: u32,
    /// For one window after the guard starts, refuse events dated more than
    /// a second before its start ([`ENV_REFUSE_BEFORE_START`]; default
    /// `true`), so a restart does not grant one more use of an event captured
    /// before it and dated more than a second before it (one dated within
    /// that second, or after the start, can be used once more). The refusal
    /// is `RateLimited { scope: Restart, .. }` (`429` with `Retry-After`),
    /// counted and logged at most once per [`GUARD_WARNING_INTERVAL`]: a
    /// client signs a new event and is admitted. It does not help across
    /// replicas, which share no state.
    pub refuse_before_start: bool,
}

impl Default for Nip98GuardConfig {
    fn default() -> Self {
        Self {
            window: Nip98Window::DEFAULT,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_per_key: DEFAULT_MAX_PER_KEY,
            max_per_address: DEFAULT_MAX_PER_ADDRESS,
            max_per_network: DEFAULT_MAX_PER_NETWORK,
            max_unaddressed: DEFAULT_MAX_UNADDRESSED,
            session_max_uses: DEFAULT_SESSION_MAX_USES,
            refuse_before_start: true,
        }
    }
}

/// A guard configuration the server must not start with
/// ([`Nip98GuardConfig::try_from_env`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GuardConfigError {
    /// [`ENV_MAX_ENTRIES`] is above [`MAX_ENTRIES_CEILING`].
    #[error(
        "{ENV_MAX_ENTRIES}={configured} is above the NIP-98 replay guard's ceiling of \
         {MAX_ENTRIES_CEILING} live ids (about 1.2 GiB at worst); set it to at most \
         {MAX_ENTRIES_CEILING}"
    )]
    AboveCeiling {
        /// The value configured.
        configured: usize,
    },
}

/// Warn once per process for each kind of configuration adjustment, however
/// many times the configuration is read (the server, the forge and the git
/// bridge each read it).
fn warn_once(flag: &std::sync::atomic::AtomicBool) -> bool {
    !flag.swap(true, std::sync::atomic::Ordering::Relaxed)
}

static WARNED_NETWORK_LOWERED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static WARNED_ADDRESS_LOWERED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static WARNED_UNADDRESSED_LOWERED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static WARNED_LEGACY_TTL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static WARNED_LEGACY_MAX_SIZE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static WARNED_CEILING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

impl Nip98GuardConfig {
    /// [`Self::try_from_env`], except that a global bound above
    /// [`MAX_ENTRIES_CEILING`] is held at the ceiling, with an error logged,
    /// instead of being refused. For library embedders; the server calls
    /// [`Self::try_from_env`] at start-up and refuses to start instead.
    #[must_use]
    pub fn from_env() -> Self {
        let mut cfg = Self::read_env();
        if cfg.max_entries > MAX_ENTRIES_CEILING {
            if warn_once(&WARNED_CEILING) {
                tracing::error!(
                    variable = ENV_MAX_ENTRIES,
                    configured = cfg.max_entries,
                    held_at = MAX_ENTRIES_CEILING,
                    "NIP-98 replay guard: the global bound is above its ceiling; holding it at \
                     the ceiling"
                );
            }
            cfg.max_entries = MAX_ENTRIES_CEILING;
        }
        cfg.fit_caps_to_bound()
    }

    /// The defaults, overridden by [`Nip98Window::from_env`] and the
    /// `ENV_*` variables of this module. An unparseable or zero value is
    /// ignored. The two retired variables ([`ENV_LEGACY_TTL_SECS`],
    /// [`ENV_LEGACY_MAX_SIZE`]) are ignored with a warning.
    ///
    /// The global bound is what was set (or [`DEFAULT_MAX_ENTRIES`]) and is
    /// never raised, so it always bounds memory. Instead, a per-network cap
    /// above `max_entries / `[`MIN_NETWORKS_AT_BOUND`] is lowered to it, and
    /// a per-address cap above the per-network cap is lowered to that, each
    /// with a warning (once per process) naming the old and new values.
    ///
    /// # Errors
    ///
    /// [`GuardConfigError::AboveCeiling`] when [`ENV_MAX_ENTRIES`] is above
    /// [`MAX_ENTRIES_CEILING`].
    pub fn try_from_env() -> Result<Self, GuardConfigError> {
        let cfg = Self::read_env();
        if cfg.max_entries > MAX_ENTRIES_CEILING {
            return Err(GuardConfigError::AboveCeiling {
                configured: cfg.max_entries,
            });
        }
        Ok(cfg.fit_caps_to_bound())
    }

    /// Lower the per-network cap to `max_entries / 8` and the per-address
    /// cap to at most the per-network cap, warning once per process for
    /// each. The global bound is left as it is.
    fn fit_caps_to_bound(mut self) -> Self {
        let network_cap = (self.max_entries / MIN_NETWORKS_AT_BOUND).max(1);
        if self.max_per_network > network_cap {
            if warn_once(&WARNED_NETWORK_LOWERED) {
                tracing::warn!(
                    variable = ENV_MAX_PER_NETWORK,
                    configured = self.max_per_network,
                    lowered_to = network_cap,
                    max_entries = self.max_entries,
                    "NIP-98 replay guard: per-network cap lowered to max_entries / \
                     {MIN_NETWORKS_AT_BOUND}, so at least {MIN_NETWORKS_AT_BOUND} networks are \
                     needed to reach the global bound; raise {ENV_MAX_ENTRIES} (memory: about \
                     1.2 KiB per id at worst) to keep the larger cap"
                );
            }
            self.max_per_network = network_cap;
        }
        if self.max_per_address > self.max_per_network {
            if warn_once(&WARNED_ADDRESS_LOWERED) {
                tracing::warn!(
                    variable = ENV_MAX_PER_ADDRESS,
                    configured = self.max_per_address,
                    lowered_to = self.max_per_network,
                    "NIP-98 replay guard: per-address cap lowered to the per-network cap"
                );
            }
            self.max_per_address = self.max_per_network;
        }
        if self.max_unaddressed > self.max_entries {
            if warn_once(&WARNED_UNADDRESSED_LOWERED) {
                tracing::warn!(
                    variable = ENV_MAX_UNADDRESSED,
                    configured = self.max_unaddressed,
                    lowered_to = self.max_entries,
                    "NIP-98 replay guard: unaddressed cap lowered to the global bound"
                );
            }
            self.max_unaddressed = self.max_entries;
        }
        self
    }

    /// The configuration as the environment sets it, before any cap is
    /// fitted to the bound.
    fn read_env() -> Self {
        fn read<T: std::str::FromStr + PartialEq + Default>(name: &str, default: T) -> T {
            std::env::var(name)
                .ok()
                .and_then(|v| v.trim().parse::<T>().ok())
                .filter(|v| *v != T::default())
                .unwrap_or(default)
        }
        if std::env::var_os(ENV_LEGACY_TTL_SECS).is_some() && warn_once(&WARNED_LEGACY_TTL) {
            tracing::warn!(
                variable = ENV_LEGACY_TTL_SECS,
                "ignored: the NIP-98 replay guard keeps each event id until its event leaves the \
                 verification window (SOLID_POD_NIP98_MAX_AGE_SECS / SOLID_POD_NIP98_MAX_FUTURE_SECS)"
            );
        }
        if std::env::var_os(ENV_LEGACY_MAX_SIZE).is_some() && warn_once(&WARNED_LEGACY_MAX_SIZE) {
            tracing::warn!(
                variable = ENV_LEGACY_MAX_SIZE,
                replacement = ENV_MAX_ENTRIES,
                "ignored: the NIP-98 replay guard's global bound is set by {ENV_MAX_ENTRIES}"
            );
        }
        let d = Self::default();
        Self {
            window: Nip98Window::from_env(),
            max_entries: read(ENV_MAX_ENTRIES, d.max_entries),
            max_per_key: read(ENV_MAX_PER_KEY, d.max_per_key),
            max_per_address: read(ENV_MAX_PER_ADDRESS, d.max_per_address),
            max_per_network: read(ENV_MAX_PER_NETWORK, d.max_per_network),
            max_unaddressed: read(ENV_MAX_UNADDRESSED, d.max_unaddressed),
            session_max_uses: read(ENV_SESSION_MAX_USES, d.session_max_uses),
            refuse_before_start: std::env::var(ENV_REFUSE_BEFORE_START)
                .ok()
                .and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
                    "1" | "true" | "on" | "yes" => Some(true),
                    "0" | "false" | "off" | "no" => Some(false),
                    _ => None,
                })
                .unwrap_or(d.refuse_before_start),
        }
    }

    fn normalised(mut self) -> Self {
        self.max_entries = self.max_entries.max(1);
        self.max_per_key = self.max_per_key.max(1);
        self.max_per_address = self.max_per_address.max(1);
        self.max_per_network = self.max_per_network.max(1);
        self.max_unaddressed = self.max_unaddressed.max(1);
        self.session_max_uses = self.session_max_uses.max(1);
        self
    }
}

/// Counters of a [`Nip98ReplayGuard`] since it was built
/// ([`Nip98ReplayGuard::stats`]). Each refusal is also logged at `warn`, at
/// most once per [`GUARD_WARNING_INTERVAL`] per kind, with keys shortened to
/// 8 hex digits and addresses to their network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Nip98GuardStats {
    /// Ids held now.
    pub live_entries: usize,
    /// Presentations admitted (first sightings and session re-uses).
    pub admitted: u64,
    /// Presentations refused as replays.
    pub replays_refused: u64,
    /// Refused because the signing key's partition was full.
    pub key_refusals: u64,
    /// Refused because the client address's partition was full.
    pub address_refusals: u64,
    /// Refused because the client network's partition was full.
    pub network_refusals: u64,
    /// Refused because the global bound was reached.
    pub global_refusals: u64,
    /// Refused because the event was dated before the guard started, inside
    /// its first window ([`Nip98GuardConfig::refuse_before_start`]).
    pub restart_refusals: u64,
    /// Refused because the event's window had passed for the guard
    /// ([`ReplayError::WindowPassed`]), after a clock step.
    pub window_refusals: u64,
    /// Live ids evicted. Always 0: the guard never evicts a live id (kept so
    /// that a monitor reading it can confirm that).
    pub evictions: u64,
}

/// An address bucket: `bits` is the address masked to `prefix` bits. The
/// callers with no address share [`Bucket::UNADDRESSED`] (prefix 0, which no
/// real address bucket has).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Bucket {
    v6: bool,
    prefix: u8,
    bits: u128,
}

impl Bucket {
    const UNADDRESSED: Self = Self {
        v6: false,
        prefix: 0,
        bits: 0,
    };

    fn of(ip: IpAddr, v4_prefix: u8, v6_prefix: u8) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(a) => {
                let raw = u128::from(u32::from(a));
                let mask = (u128::from(u32::MAX) << (32 - u32::from(v4_prefix))) & 0xffff_ffff;
                Self {
                    v6: false,
                    prefix: v4_prefix,
                    bits: raw & mask,
                }
            }
            IpAddr::V6(a) => {
                let raw = u128::from(a);
                let mask = u128::MAX << (128 - u32::from(v6_prefix));
                Self {
                    v6: true,
                    prefix: v6_prefix,
                    bits: raw & mask,
                }
            }
        }
    }

    fn address(ip: IpAddr) -> Self {
        Self::of(ip, 32, 64)
    }

    fn network(ip: IpAddr) -> Self {
        Self::of(ip, 24, 48)
    }

    /// The bucket written as a prefix (`192.0.2.0/24`), or `unaddressed`.
    fn label(self) -> String {
        if self == Self::UNADDRESSED {
            "unaddressed".into()
        } else if self.v6 {
            format!("{}/{}", std::net::Ipv6Addr::from(self.bits), self.prefix)
        } else {
            // A v4 bucket holds a masked 32-bit address.
            let v4 = u32::try_from(self.bits).unwrap_or(0);
            format!("{}/{}", std::net::Ipv4Addr::from(v4), self.prefix)
        }
    }

    /// The network of `origin`, written for a log line: safe to log, since it
    /// never names one host.
    fn masked(origin: ClientOrigin) -> String {
        match origin {
            ClientOrigin::Address(ip) => Self::network(ip).label(),
            ClientOrigin::UnforwardedPeer(ip) => {
                format!("{} (unforwarded local peer)", Self::network(ip).label())
            }
            _ => Self::UNADDRESSED.label(),
        }
    }
}

/// Seconds of grace before the guard's start within which an event is not
/// treated as dated before it ([`Nip98GuardConfig::refuse_before_start`]).
const START_GRACE_SECS: u64 = 1;

/// The most disjoint ranges of forgotten window ends the guard holds; past
/// it the two closest ranges are joined (see the module documentation).
const MAX_FORGOTTEN_RANGES: usize = 64;

/// How far behind the current reading a gap between two forgotten ranges
/// must lie before the guard fills it at no cost when it is over
/// [`MAX_FORGOTTEN_RANGES`]. A day: a clock error of less than a day leaves a
/// gap nearer than that, which is then joined only if it is the narrowest.
const JOIN_FREE_BEHIND_SECS: u64 = 86_400;

/// Hash-map capacity (slots) below which the guard never bothers to shrink a
/// map after a purge.
const SHRINK_FLOOR: usize = 1_024;

/// `p` when it holds `cap` or more live ids.
fn full_partition(p: Option<&Partition>, cap: usize) -> Option<&Partition> {
    p.filter(|p| p.live.len() >= cap)
}

/// A key shortened for logging.
fn short_key(key: &str) -> String {
    let head: String = key.chars().take(8).collect();
    format!("{head}…")
}

/// Ordering of live ids: the second at which the id's event stops verifying,
/// then insertion order.
type Expiry = (u64, u64);

#[derive(Debug)]
struct Entry {
    at: Expiry,
    key: Arc<str>,
    /// `None` when the address and network partitions do not apply
    /// ([`ClientOrigin::UnforwardedPeer`]).
    address: Option<Bucket>,
    network: Option<Bucket>,
    /// `Some` for an id admitted as a git session token.
    session: Option<Session>,
}

/// A git `*` session token's uses and the origin it is bound to.
#[derive(Debug)]
struct Session {
    uses: u32,
    bound_to: SessionBinding,
}

/// Where a git session token may be presented again: the origin of its first
/// use. An unforwarded local peer is bound to its exact address, so another
/// internal host cannot reuse a captured token; no address never matches an
/// address, nor the reverse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionBinding {
    /// An IPv4 address or IPv6 /64 the server trusts.
    Address(Bucket),
    /// The exact socket peer of an unforwarded local peer.
    Peer(IpAddr),
    /// No address.
    Unaddressed,
}

impl SessionBinding {
    fn of(origin: ClientOrigin) -> Self {
        match origin {
            ClientOrigin::Address(ip) => Self::Address(Bucket::address(ip)),
            ClientOrigin::UnforwardedPeer(ip) => Self::Peer(ip.to_canonical()),
            _ => Self::Unaddressed,
        }
    }
}

#[derive(Debug, Default)]
struct Partition {
    live: BTreeSet<Expiry>,
}

impl Partition {
    fn retry_after(&self, now: u64) -> Duration {
        let first = self.live.first().map_or(now, |e| e.0);
        Duration::from_secs(first.saturating_sub(now).saturating_add(1))
    }
}

#[derive(Debug, Clone, Copy)]
enum Warning {
    Key,
    Address,
    Network,
    Global,
    Clock,
    Window,
    Restart,
}

#[derive(Debug, Default)]
struct State {
    entries: HashMap<String, Entry>,
    order: BTreeMap<Expiry, String>,
    keys: HashMap<Arc<str>, Partition>,
    addresses: HashMap<Bucket, Partition>,
    networks: HashMap<Bucket, Partition>,
    seq: u64,
    stats: Nip98GuardStats,
    last_warning: [Option<Instant>; 7],
    /// The latest Unix time this guard has been given (by an admission or
    /// [`Nip98ReplayGuard::purge_expired`]): for the backward-step warning
    /// and the restart rule's first window. Ids are purged against the
    /// reading given, not this.
    latest: u64,
    /// Forgotten window ends: disjoint, non-adjacent inclusive ranges of
    /// Unix seconds, `start -> end`. Every purged id's window end is added
    /// before the id is dropped and nothing is ever removed, so an event
    /// whose window end is here may have had its id forgotten and is refused.
    forgotten: BTreeMap<u64, u64>,
    /// Logged once: a loopback or private peer reached the guard with no
    /// trusted forwarded address.
    warned_unforwarded: bool,
    /// Logged once: an address partition filled for a loopback or private
    /// address.
    warned_local_full: bool,
}

impl State {
    fn warn_due(&mut self, kind: Warning) -> bool {
        let slot = &mut self.last_warning[kind as usize];
        let now = Instant::now();
        let due = slot.is_none_or(|t| now.saturating_duration_since(t) >= GUARD_WARNING_INTERVAL);
        if due {
            *slot = Some(now);
        }
        due
    }

    /// Record the time `now` and return the latest time seen. A reading
    /// more than a second behind it is a backward clock step, logged at most
    /// once per [`GUARD_WARNING_INTERVAL`].
    fn observe(&mut self, now: u64) -> u64 {
        if now.saturating_add(1) < self.latest && self.warn_due(Warning::Clock) {
            tracing::warn!(
                behind_secs = self.latest - now,
                "NIP-98 replay guard: the clock is behind the latest time this guard has seen; \
                 ids admitted since are kept until it catches up, and events whose window ends \
                 where ids were already forgotten are refused"
            );
        }
        self.latest = self.latest.max(now);
        self.latest
    }

    /// Add the window end `at` of an id about to be forgotten to
    /// [`State::forgotten`]. `now` is the reading, used only to choose which
    /// ranges to join past [`MAX_FORGOTTEN_RANGES`].
    fn forget(&mut self, at: u64, now: u64) {
        if let Some((&start, &end)) = self.forgotten.range(..=at).next_back() {
            if end >= at {
                return;
            }
            if end + 1 == at {
                let end = at
                    .checked_add(1)
                    .and_then(|next| self.forgotten.remove(&next))
                    .unwrap_or(at);
                self.forgotten.insert(start, end);
                return;
            }
        }
        let end = at
            .checked_add(1)
            .and_then(|next| self.forgotten.remove(&next))
            .unwrap_or(at);
        self.forgotten.insert(at, end);
        if self.forgotten.len() > MAX_FORGOTTEN_RANGES {
            self.join_closest_ranges(now);
        }
    }

    /// Join two neighbouring forgotten ranges, filling the gap between them
    /// (which only adds refused seconds): a gap lying more than
    /// [`JOIN_FREE_BEHIND_SECS`] behind `now` first, since no event that
    /// verifies near now has its window end there; otherwise the narrowest
    /// gap.
    ///
    /// "Behind `now`" alone is not enough to make a gap free to fill. While
    /// the clock runs ahead, the gap the step left lies behind the reading
    /// too, and filling it refuses every honest event from the correction
    /// until the clock passes the forward period: the outage this rule exists
    /// to bound. About 64 requests during a forward period used to do that.
    fn join_closest_ranges(&mut self, now: u64) {
        let mut best: Option<(u64, u64, u64)> = None;
        let mut previous: Option<(u64, u64)> = None;
        for (&start, &end) in &self.forgotten {
            if let Some((left, left_end)) = previous {
                let cost = if start.saturating_add(JOIN_FREE_BEHIND_SECS) <= now {
                    0
                } else {
                    start - left_end
                };
                if best.is_none_or(|(c, _, _)| cost < c) {
                    best = Some((cost, left, start));
                }
            }
            previous = Some((start, end));
        }
        if let Some((_, left, right)) = best {
            if let Some(right_end) = self.forgotten.remove(&right) {
                self.forgotten.insert(left, right_end);
            }
        }
    }

    /// The end of the forgotten range holding the window end `at`, if any.
    fn forgotten_through(&self, at: u64) -> Option<u64> {
        self.forgotten
            .range(..=at)
            .next_back()
            .and_then(|(_, &end)| (end >= at).then_some(end))
    }

    fn insert(&mut self, id: String, entry: Entry) {
        let at = entry.at;
        self.keys
            .entry(Arc::clone(&entry.key))
            .or_default()
            .live
            .insert(at);
        if let Some(a) = entry.address {
            self.addresses.entry(a).or_default().live.insert(at);
        }
        if let Some(n) = entry.network {
            self.networks.entry(n).or_default().live.insert(at);
        }
        self.order.insert(at, id.clone());
        self.entries.insert(id, entry);
    }

    fn remove(&mut self, id: &str) -> Option<Entry> {
        fn drop_from<K: std::hash::Hash + Eq>(map: &mut HashMap<K, Partition>, k: &K, at: &Expiry) {
            if let Some(p) = map.get_mut(k) {
                p.live.remove(at);
                if p.live.is_empty() {
                    map.remove(k);
                }
            }
        }
        let entry = self.entries.remove(id)?;
        let at = entry.at;
        self.order.remove(&at);
        drop_from(&mut self.keys, &entry.key, &at);
        if let Some(a) = entry.address {
            drop_from(&mut self.addresses, &a, &at);
        }
        if let Some(n) = entry.network {
            drop_from(&mut self.networks, &n, &at);
        }
        Some(entry)
    }

    /// Drop every id whose event no longer verifies at `now`, recording its
    /// window end in [`State::forgotten`] first.
    fn purge(&mut self, now: u64) -> usize {
        let mut removed = 0;
        while let Some((&at, id)) = self.order.first_key_value() {
            if at.0 >= now {
                break;
            }
            let id = id.clone();
            self.forget(at.0, now);
            self.remove(&id);
            removed += 1;
        }
        if removed > 0 {
            self.release_spare_capacity();
        }
        removed
    }

    /// Give back hash-map capacity a flood left behind: a map never shrinks
    /// on its own, so without this the memory of the largest flood is held
    /// for the life of the process. A map is rebuilt at twice its length once
    /// it is less than a quarter full (and above [`SHRINK_FLOOR`] slots), so
    /// the cost is amortised over the removals that emptied it.
    fn release_spare_capacity(&mut self) {
        fn shrink<K: std::hash::Hash + Eq, V>(map: &mut HashMap<K, V>) {
            let capacity = map.capacity();
            if capacity > SHRINK_FLOOR && map.len() < capacity / 4 {
                map.shrink_to(map.len().saturating_mul(2));
            }
        }
        shrink(&mut self.entries);
        shrink(&mut self.keys);
        shrink(&mut self.addresses);
        shrink(&mut self.networks);
    }

    /// Seconds until the oldest live id expires, so a global slot frees.
    fn global_retry_after(&self, now: u64) -> Duration {
        let first = self.order.first_key_value().map_or(now, |(e, _)| e.0);
        Duration::from_secs(first.saturating_sub(now).saturating_add(1))
    }
}

/// The partitioned NIP-98 replay guard (see the [module documentation](self)).
///
/// Cheap to [`Clone`]; clones share state. Build one per process and give a
/// clone to every route that accepts NIP-98 (the server, the forge and the git
/// bridge share one).
///
/// ```
/// # #[cfg(feature = "nip98-schnorr")] {
/// use solid_pod_rs::auth::nip98;
/// use solid_pod_rs::auth::replay_guard::{Nip98ReplayGuard, ReplayError};
///
/// let guard = Nip98ReplayGuard::default();
/// let now = 1_800_000_000;
/// let sk = "11".repeat(32);
/// let header = nip98::authorization_header(
///     &nip98::mint("https://pod.example/a", "GET", &sk, now).unwrap(),
/// );
/// let v = nip98::verify_at_with_window(
///     &header, "https://pod.example/a", "GET", None, now,
///     nip98::MatchPolicy::Strict, guard.window(),
/// ).unwrap();
/// let client = Some("203.0.113.7".parse().unwrap());
/// assert!(guard.admit(&v, client, now).is_ok());
/// assert!(matches!(guard.admit(&v, client, now), Err(ReplayError::Replayed { .. })));
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Nip98ReplayGuard {
    inner: Arc<Mutex<State>>,
    config: Nip98GuardConfig,
    /// Unix second the guard started, when
    /// [`Nip98GuardConfig::refuse_before_start`] is on.
    started_at: Option<u64>,
}

impl Default for Nip98ReplayGuard {
    fn default() -> Self {
        Self::new(Nip98GuardConfig::default())
    }
}

impl Nip98ReplayGuard {
    /// A guard with `config` (each count raised to at least 1).
    #[must_use]
    ///
    /// With [`Nip98GuardConfig::refuse_before_start`] on, the guard's start
    /// is the system clock now.
    pub fn new(config: Nip98GuardConfig) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self::with_start(config, now)
    }

    /// [`Self::new`] with an explicit start (Unix seconds), for tests and
    /// embedders with their own clock.
    #[must_use]
    pub fn with_start(config: Nip98GuardConfig, started_at: u64) -> Self {
        let config = config.normalised();
        Self {
            inner: Arc::new(Mutex::new(State::default())),
            started_at: config.refuse_before_start.then_some(started_at),
            config,
        }
    }

    /// A guard with [`Nip98GuardConfig::from_env`].
    #[must_use]
    pub fn from_env() -> Self {
        Self::new(Nip98GuardConfig::from_env())
    }

    /// The configuration in force.
    #[must_use]
    pub fn config(&self) -> Nip98GuardConfig {
        self.config
    }

    /// The verification window. Verify with this window
    /// (`nip98::verify_at_with_window`) so that ids are kept exactly as long
    /// as their events verify.
    #[must_use]
    pub fn window(&self) -> Nip98Window {
        self.config.window
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Ids held now (including any not yet purged after expiry).
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// `true` when no id is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Counters since the guard was built.
    #[must_use]
    pub fn stats(&self) -> Nip98GuardStats {
        let s = self.lock();
        Nip98GuardStats {
            live_entries: s.entries.len(),
            ..s.stats
        }
    }

    /// Drop every id whose event no longer verifies at `now` (Unix seconds);
    /// returns how many. [`Self::admit`] does this itself; call it to release
    /// memory when idle.
    ///
    /// `now` should be the verifier's own clock reading, the one passed to
    /// [`Self::admit`]. A later time forgets ids early; their window ends are
    /// recorded, so those events are still refused
    /// ([`ReplayError::WindowPassed`]), and so is an honest event whose
    /// window end falls on one of those seconds until the clock passes it.
    pub fn purge_expired(&self, now: u64) -> usize {
        let mut s = self.lock();
        s.observe(now);
        s.purge(now)
    }

    /// Record a verified event as used; [`Self::admit_origin`] with
    /// `ClientOrigin::from(client)`: `Some` is a trusted client address,
    /// `None` counts as the one shared unaddressed client (capped like any
    /// address).
    ///
    /// # Errors
    ///
    /// As [`Self::admit_origin`].
    pub fn admit(
        &self,
        verified: &Nip98Verified,
        client: Option<IpAddr>,
        now: u64,
    ) -> Result<(), ReplayError> {
        self.admit_inner(verified, client.into(), now, false)
    }

    /// Record a verified event as used.
    ///
    /// `verified` must come from a NIP-98 verification at `now` (Unix
    /// seconds) with [`Self::window`]; `origin` says where the request came
    /// from ([`ClientOrigin`]).
    ///
    /// # Errors
    ///
    /// * [`ReplayError::Replayed`]: the id was already used inside its
    ///   window. A replay takes no slot.
    /// * [`ReplayError::RateLimited`]: the signing key's, address's or
    ///   network's partition is full, or the global bound is reached (scope
    ///   [`ReplayScope::Global`]); nothing was recorded and nothing evicted.
    pub fn admit_origin(
        &self,
        verified: &Nip98Verified,
        origin: ClientOrigin,
        now: u64,
    ) -> Result<(), ReplayError> {
        self.admit_inner(verified, origin, now, false)
    }

    /// [`Self::admit`] for the git bridge; [`Self::admit_session_origin`]
    /// with `ClientOrigin::from(client)`.
    ///
    /// # Errors
    ///
    /// As [`Self::admit_session_origin`].
    pub fn admit_session(
        &self,
        verified: &Nip98Verified,
        client: Option<IpAddr>,
        now: u64,
    ) -> Result<(), ReplayError> {
        self.admit_inner(verified, client.into(), now, verified.method == "*")
    }

    /// [`Self::admit_origin`] for the git bridge, where one event signed for
    /// method `*` serves the several requests of one git operation: such an
    /// event may be presented up to [`Nip98GuardConfig::session_max_uses`]
    /// times inside its window, and only from the origin of its first use:
    /// the same IPv4 address or IPv6 /64 for [`ClientOrigin::Address`], the
    /// exact same socket peer address for [`ClientOrigin::UnforwardedPeer`],
    /// and only another caller with no address for [`ClientOrigin::Unknown`]
    /// (no address never matches an address, nor the reverse). An event
    /// signed for any other method is single-use.
    ///
    /// # Errors
    ///
    /// As [`Self::admit_origin`]; a re-use from another origin, or past the
    /// limit, is [`ReplayError::Replayed`].
    pub fn admit_session_origin(
        &self,
        verified: &Nip98Verified,
        origin: ClientOrigin,
        now: u64,
    ) -> Result<(), ReplayError> {
        self.admit_inner(verified, origin, now, verified.method == "*")
    }

    fn admit_inner(
        &self,
        verified: &Nip98Verified,
        origin: ClientOrigin,
        now: u64,
        session: bool,
    ) -> Result<(), ReplayError> {
        let cfg = self.config;
        let (address, network) = match origin {
            ClientOrigin::Address(ip) => (Some(Bucket::address(ip)), Some(Bucket::network(ip))),
            ClientOrigin::UnforwardedPeer(_) => (None, None),
            _ => (Some(Bucket::UNADDRESSED), Some(Bucket::UNADDRESSED)),
        };
        let mut guard = self.lock();
        // Borrow the fields separately (an entry and the counters together).
        let s = &mut *guard;
        // Ids are purged against the reading given; every forgotten window
        // end is recorded, so a clock that steps back cannot bring back an
        // event whose id was forgotten.
        let latest = s.observe(now);
        s.purge(now);

        if let ClientOrigin::UnforwardedPeer(peer) = origin {
            if !s.warned_unforwarded {
                s.warned_unforwarded = true;
                tracing::warn!(
                    peer = %peer,
                    "NIP-98 replay guard: requests arrive from a named proxy, or a loopback or \
                     private peer, with no trusted forwarded address, so per-address and \
                     per-network limits are not applied to them and one source can hold the \
                     global bound alone (about 542 future-dated events a second at the \
                     defaults). Behind a reverse proxy, set --trust-proxy (JSS_TRUST_PROXY) and \
                     have the proxy write X-Forwarded-For. If clients connect from a private \
                     network themselves, set --nip98-local-clients (JSS_NIP98_LOCAL_CLIENTS)"
                );
            }
        }

        if let Some(e) = s.entries.get_mut(&verified.event_id) {
            let remaining = Duration::from_secs(e.at.0.saturating_sub(now).saturating_add(1));
            if let Some(sess) = e.session.as_mut() {
                if session
                    && sess.bound_to == SessionBinding::of(origin)
                    && sess.uses < cfg.session_max_uses
                {
                    sess.uses += 1;
                    s.stats.admitted = s.stats.admitted.saturating_add(1);
                    return Ok(());
                }
            }
            s.stats.replays_refused = s.stats.replays_refused.saturating_add(1);
            return Err(ReplayError::Replayed { ttl: remaining });
        }

        // An event whose window end is where ids were forgotten may be one
        // of them: refuse it rather than admit it again. (So is one whose
        // window ended before this reading, which no verifier passes.)
        let valid_until = cfg.window.valid_until(verified.created_at);
        let passed = if valid_until < now {
            Some(now - valid_until)
        } else {
            s.forgotten_through(valid_until)
                .map(|end| end - valid_until)
        };
        if let Some(behind) = passed {
            s.stats.window_refusals = s.stats.window_refusals.saturating_add(1);
            let total = s.stats.window_refusals;
            if s.warn_due(Warning::Window) {
                tracing::warn!(
                    behind_secs = behind,
                    refusals_total = total,
                    "NIP-98 replay guard: refusing an event whose window has passed for this \
                     guard (its window ends where ids were forgotten: the server clock stepped \
                     back); answered as unauthenticated. After a correction this lasts at most \
                     about 120 s; a restart clears it at once"
                );
            }
            return Err(ReplayError::WindowPassed {
                behind: Duration::from_secs(behind),
            });
        }

        // A restart must not grant one more use of an event captured before
        // it (second independent review, finding 7). Only inside the first window (later an
        // event dated before the start no longer verifies anyway), and only
        // once the clock has reached the start. One second of grace covers
        // the rounding of both times to whole seconds.
        if let Some(start) = self.started_at {
            if (start..=start.saturating_add(cfg.window.max_age_secs)).contains(&latest)
                && verified.created_at.saturating_add(START_GRACE_SECS) < start
            {
                s.stats.restart_refusals = s.stats.restart_refusals.saturating_add(1);
                let total = s.stats.restart_refusals;
                let retry_after = Duration::from_secs((start - verified.created_at).max(1));
                if s.warn_due(Warning::Restart) {
                    tracing::warn!(
                        dated_before_start_secs = start - verified.created_at,
                        retry_after_secs = retry_after.as_secs(),
                        refusals_total = total,
                        "NIP-98 replay guard: refusing an event dated before this server started \
                         (within its first window) with 429 scope restart; the client must sign \
                         a new event. A client whose clock lags is refused for about its lag"
                    );
                }
                return Err(ReplayError::RateLimited {
                    scope: ReplayScope::Restart,
                    retry_after,
                });
            }
        }

        let key: Arc<str> = Arc::from(verified.pubkey.as_str());
        let (address_cap, network_cap) = if address == Some(Bucket::UNADDRESSED) {
            (cfg.max_unaddressed, cfg.max_unaddressed)
        } else {
            (cfg.max_per_address, cfg.max_per_network)
        };
        let refusal = if let Some(p) = full_partition(s.keys.get(&key), cfg.max_per_key) {
            Some((ReplayScope::Key, p.retry_after(now), Warning::Key))
        } else if let Some(p) =
            address.and_then(|a| full_partition(s.addresses.get(&a), address_cap))
        {
            Some((ReplayScope::Address, p.retry_after(now), Warning::Address))
        } else if let Some(p) =
            network.and_then(|n| full_partition(s.networks.get(&n), network_cap))
        {
            Some((ReplayScope::Network, p.retry_after(now), Warning::Network))
        } else if s.entries.len() >= cfg.max_entries {
            Some((
                ReplayScope::Global,
                s.global_retry_after(now),
                Warning::Global,
            ))
        } else {
            None
        };
        if let Some((scope, retry_after, kind)) = refusal {
            let counter = match kind {
                Warning::Key => &mut s.stats.key_refusals,
                Warning::Address => &mut s.stats.address_refusals,
                Warning::Network => &mut s.stats.network_refusals,
                Warning::Global | Warning::Clock | Warning::Window | Warning::Restart => {
                    &mut s.stats.global_refusals
                }
            };
            *counter = counter.saturating_add(1);
            let total = *counter;
            if s.warn_due(kind) {
                tracing::warn!(
                    scope = scope.as_str(),
                    key = %short_key(&key),
                    network = %Bucket::masked(origin),
                    retry_after_secs = retry_after.as_secs(),
                    refusals_total = total,
                    "NIP-98 replay guard: partition full; refusing this partition's new credentials \
                     with 429 (nothing is evicted)"
                );
            }
            if let (Warning::Address, ClientOrigin::Address(ip)) = (kind, origin) {
                if (is_local_peer(ip) || is_shared_address(ip)) && !s.warned_local_full {
                    s.warned_local_full = true;
                    tracing::warn!(
                        network = %Bucket::masked(origin),
                        "NIP-98 replay guard: the address partition of a loopback, private or \
                         shared-address-space (100.64.0.0/10) address is full. If this is a \
                         reverse proxy, every client behind it shares that partition (17 \
                         future-dated events a second lock them all out): set --trust-proxy \
                         (JSS_TRUST_PROXY) and have the proxy write X-Forwarded-For, or name it \
                         in --nip98-proxy-peers (JSS_NIP98_PROXY_PEERS)"
                    );
                }
            }
            return Err(ReplayError::RateLimited { scope, retry_after });
        }

        s.seq = s.seq.wrapping_add(1);
        let at = (valid_until, s.seq);
        s.insert(
            verified.event_id.clone(),
            Entry {
                at,
                key,
                address,
                network,
                session: session.then(|| Session {
                    uses: 1,
                    bound_to: SessionBinding::of(origin),
                }),
            },
        );
        s.stats.admitted = s.stats.admitted.saturating_add(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verified(id: &str, key: &str, created_at: u64, method: &str) -> Nip98Verified {
        Nip98Verified {
            pubkey: key.to_string(),
            url: "https://pod.example/x".into(),
            method: method.into(),
            payload_hash: None,
            created_at,
            event_id: id.to_string(),
        }
    }

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    fn cfg(entries: usize, key: usize, addr: usize, net: usize) -> Nip98GuardConfig {
        Nip98GuardConfig {
            max_entries: entries,
            max_per_key: key,
            max_per_address: addr,
            max_per_network: net,
            ..Nip98GuardConfig::default()
        }
    }

    #[test]
    fn a_replay_is_refused_and_takes_no_slot() {
        let g = Nip98ReplayGuard::new(cfg(8, 8, 8, 8));
        let v = verified("a", "k", 100, "GET");
        g.admit(&v, ip("192.0.2.1"), 100).unwrap();
        assert!(matches!(
            g.admit(&v, ip("198.51.100.1"), 100),
            Err(ReplayError::Replayed { .. })
        ));
        assert_eq!(g.len(), 1);
        assert_eq!(g.stats().replays_refused, 1);
    }

    #[test]
    fn an_id_is_kept_exactly_while_its_event_verifies() {
        let g = Nip98ReplayGuard::new(Nip98GuardConfig::default());
        let v = verified("a", "k", 1_000, "GET");
        g.admit(&v, None, 1_000).unwrap();
        // valid_until = 1_060: still a replay at 1_060, forgotten at 1_061,
        // when the verifier itself would refuse the event.
        assert!(g.admit(&v, None, 1_060).is_err());
        assert!(Nip98Window::DEFAULT.accepts(1_000, 1_060));
        assert!(!Nip98Window::DEFAULT.accepts(1_000, 1_061));
        assert_eq!(g.purge_expired(1_061), 1);
        assert!(g.is_empty());
    }

    #[test]
    fn a_full_key_partition_refuses_only_that_key() {
        let g = Nip98ReplayGuard::new(cfg(100, 2, 100, 100));
        g.admit(&verified("1", "k", 100, "GET"), None, 100).unwrap();
        g.admit(&verified("2", "k", 110, "GET"), None, 110).unwrap();
        match g.admit(&verified("3", "k", 110, "GET"), None, 110) {
            Err(ReplayError::RateLimited { scope, retry_after }) => {
                assert_eq!(scope, ReplayScope::Key);
                // The oldest id (valid until 160) frees at 161.
                assert_eq!(retry_after, Duration::from_secs(51));
            }
            other => panic!("expected key refusal, got {other:?}"),
        }
        g.admit(&verified("4", "other", 110, "GET"), None, 110)
            .unwrap();
        assert_eq!(g.stats().key_refusals, 1);
    }

    #[test]
    fn address_and_network_partitions_refuse_only_their_clients() {
        let g = Nip98ReplayGuard::new(cfg(100, 100, 2, 3));
        g.admit(&verified("1", "a", 100, "GET"), ip("192.0.2.1"), 100)
            .unwrap();
        g.admit(&verified("2", "b", 100, "GET"), ip("192.0.2.1"), 100)
            .unwrap();
        assert!(matches!(
            g.admit(&verified("3", "c", 100, "GET"), ip("192.0.2.1"), 100),
            Err(ReplayError::RateLimited {
                scope: ReplayScope::Address,
                ..
            })
        ));
        // Same /24, other address: the network has one slot left.
        g.admit(&verified("4", "d", 100, "GET"), ip("192.0.2.2"), 100)
            .unwrap();
        assert!(matches!(
            g.admit(&verified("5", "e", 100, "GET"), ip("192.0.2.3"), 100),
            Err(ReplayError::RateLimited {
                scope: ReplayScope::Network,
                ..
            })
        ));
        // Another network is untouched.
        g.admit(&verified("6", "f", 100, "GET"), ip("198.51.100.1"), 100)
            .unwrap();
        // IPv6: a /64 is one address, a /48 one network.
        g.admit(&verified("7", "g", 100, "GET"), ip("2001:db8:1:1::1"), 100)
            .unwrap();
        g.admit(&verified("8", "h", 100, "GET"), ip("2001:db8:1:1::2"), 100)
            .unwrap();
        assert!(matches!(
            g.admit(&verified("9", "i", 100, "GET"), ip("2001:db8:1:1::3"), 100),
            Err(ReplayError::RateLimited {
                scope: ReplayScope::Address,
                ..
            })
        ));
        let s = g.stats();
        assert_eq!((s.address_refusals, s.network_refusals), (2, 1));
    }

    #[test]
    fn ipv4_mapped_ipv6_counts_as_the_ipv4_address() {
        let g = Nip98ReplayGuard::new(cfg(100, 100, 1, 100));
        g.admit(&verified("1", "a", 100, "GET"), ip("192.0.2.1"), 100)
            .unwrap();
        assert!(matches!(
            g.admit(&verified("2", "b", 100, "GET"), ip("::ffff:192.0.2.1"), 100),
            Err(ReplayError::RateLimited {
                scope: ReplayScope::Address,
                ..
            })
        ));
    }

    #[test]
    fn the_global_bound_refuses_and_never_evicts() {
        let g = Nip98ReplayGuard::new(cfg(4, 100, 100, 100));
        g.admit(&verified("honest", "h", 90, "GET"), ip("198.51.100.7"), 90)
            .unwrap();
        for (i, t) in [(1, 95), (2, 96), (3, 97)] {
            g.admit(
                &verified(&format!("f{i}"), &format!("k{i}"), t, "GET"),
                ip("192.0.2.1"),
                t,
            )
            .unwrap();
        }
        match g.admit(&verified("f4", "k4", 98, "GET"), ip("203.0.113.1"), 98) {
            Err(ReplayError::RateLimited { scope, retry_after }) => {
                assert_eq!(scope, ReplayScope::Global);
                // The oldest id (valid until 150) frees at 151.
                assert_eq!(retry_after, Duration::from_secs(53));
            }
            other => panic!("expected a global refusal, got {other:?}"),
        }
        let s = g.stats();
        assert_eq!((s.live_entries, s.evictions, s.global_refusals), (4, 0, 1));
        // Every admitted id is still a replay, from anywhere.
        assert!(matches!(
            g.admit(&verified("honest", "h", 90, "GET"), ip("192.0.2.200"), 98),
            Err(ReplayError::Replayed { .. })
        ));
        // Once the oldest id expires, a new one fits.
        g.admit(&verified("f5", "k5", 151, "GET"), ip("203.0.113.1"), 151)
            .unwrap();
    }

    #[test]
    fn unaddressed_callers_share_one_capped_address() {
        let mut c = cfg(100, 100, 100, 100);
        c.max_unaddressed = 2;
        let g = Nip98ReplayGuard::new(c);
        g.admit(&verified("1", "a", 100, "GET"), None, 100).unwrap();
        g.admit(&verified("2", "b", 100, "GET"), None, 100).unwrap();
        assert!(matches!(
            g.admit(&verified("3", "c", 100, "GET"), None, 100),
            Err(ReplayError::RateLimited {
                scope: ReplayScope::Address,
                ..
            })
        ));
        // An addressed client is unaffected.
        g.admit(&verified("4", "d", 100, "GET"), ip("192.0.2.1"), 100)
            .unwrap();
    }

    #[test]
    fn an_unforwarded_local_peer_gets_key_partitions_and_the_global_bound_only() {
        let g = Nip98ReplayGuard::new(cfg(6, 2, 1, 1));
        let proxy = ClientOrigin::UnforwardedPeer("127.0.0.1".parse().unwrap());
        for i in 0..4 {
            g.admit_origin(
                &verified(&i.to_string(), &format!("k{i}"), 100, "GET"),
                proxy,
                100,
            )
            .unwrap();
        }
        // The key partition still applies.
        g.admit_origin(&verified("k0b", "k0", 100, "GET"), proxy, 100)
            .unwrap();
        assert!(matches!(
            g.admit_origin(&verified("k0c", "k0", 100, "GET"), proxy, 100),
            Err(ReplayError::RateLimited {
                scope: ReplayScope::Key,
                ..
            })
        ));
        // And the global bound.
        g.admit_origin(&verified("5", "k5", 100, "GET"), proxy, 100)
            .unwrap();
        assert!(matches!(
            g.admit_origin(&verified("6", "k6", 100, "GET"), proxy, 100),
            Err(ReplayError::RateLimited {
                scope: ReplayScope::Global,
                ..
            })
        ));
        // The same peer as a trusted address would have been capped at 1.
        let h = Nip98ReplayGuard::new(cfg(6, 2, 1, 1));
        h.admit(&verified("1", "a", 100, "GET"), ip("127.0.0.1"), 100)
            .unwrap();
        assert!(h
            .admit(&verified("2", "b", 100, "GET"), ip("127.0.0.1"), 100)
            .is_err());
    }

    #[test]
    fn origins_follow_the_forwarded_address_then_the_peer() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let pubip: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(
            ClientOrigin::from_peer(Some(lo), Some(pubip)),
            ClientOrigin::Address(pubip)
        );
        assert_eq!(
            ClientOrigin::from_peer(Some(lo), None),
            ClientOrigin::UnforwardedPeer(lo)
        );
        assert_eq!(
            ClientOrigin::from_peer(Some(pubip), None),
            ClientOrigin::Address(pubip)
        );
        assert_eq!(ClientOrigin::from_peer(None, None), ClientOrigin::Unknown);
        for local in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.0.1",
            "::1",
            "fd12::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_local_peer(local.parse().unwrap()), "{local}");
        }
        for public in [
            "203.0.113.7",
            "100.64.0.1",
            "2001:db8::1",
            "::ffff:203.0.113.7",
        ] {
            assert!(!is_local_peer(public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn expired_ids_are_dropped_before_the_bound_refuses() {
        let g = Nip98ReplayGuard::new(cfg(1, 10, 10, 10));
        g.admit(&verified("old", "a", 100, "GET"), None, 100)
            .unwrap();
        g.admit(&verified("new", "b", 200, "GET"), None, 200)
            .unwrap();
        assert_eq!(g.stats().evictions, 0);
        assert_eq!(g.len(), 1);
    }

    #[test]
    fn a_git_session_token_serves_its_operation_from_one_address_only() {
        let mut c = cfg(100, 100, 100, 100);
        c.session_max_uses = 3;
        let g = Nip98ReplayGuard::new(c);
        let v = verified("s", "k", 100, "*");
        for _ in 0..3 {
            g.admit_session(&v, ip("192.0.2.1"), 100).unwrap();
        }
        assert!(matches!(
            g.admit_session(&v, ip("192.0.2.1"), 100),
            Err(ReplayError::Replayed { .. })
        ));
        let w = verified("t", "k", 100, "*");
        g.admit_session(&w, ip("192.0.2.1"), 100).unwrap();
        assert!(
            matches!(
                g.admit_session(&w, ip("192.0.2.2"), 100),
                Err(ReplayError::Replayed { .. })
            ),
            "another address is a replay"
        );
        assert!(
            g.admit(&w, ip("192.0.2.1"), 100).is_err(),
            "a non-session route never re-admits"
        );
        // A token for one method is single-use on the git route too.
        let strict = verified("u", "k", 100, "GET");
        g.admit_session(&strict, ip("192.0.2.1"), 100).unwrap();
        assert!(g.admit_session(&strict, ip("192.0.2.1"), 100).is_err());
        assert_eq!(g.len(), 3, "re-uses take no extra slot");
    }

    /// Second independent review, finding 7: inside the first window after the start, an
    /// event dated before it is refused (retryable); outside it, with the
    /// setting off, or while the clock has not reached the start, it is not.
    #[test]
    fn events_dated_before_the_start_are_refused_for_one_window() {
        let start = 10_000;
        let g = Nip98ReplayGuard::with_start(Nip98GuardConfig::default(), start);
        match g.admit(&verified("old", "k", start - 30, "GET"), None, start + 5) {
            Err(ReplayError::RateLimited { scope, retry_after }) => {
                assert_eq!(scope, ReplayScope::Restart);
                assert_eq!(retry_after, Duration::from_secs(30));
            }
            other => panic!("expected a restart refusal, got {other:?}"),
        }
        // One second of grace for rounding.
        g.admit(&verified("edge", "k", start - 1, "GET"), None, start)
            .unwrap();
        g.admit(&verified("new", "k", start + 5, "GET"), None, start + 5)
            .unwrap();
        assert_eq!(g.stats().restart_refusals, 1);

        let off = Nip98GuardConfig {
            refuse_before_start: false,
            ..Nip98GuardConfig::default()
        };
        let h = Nip98ReplayGuard::with_start(off, start);
        h.admit(&verified("old", "k", start - 30, "GET"), None, start + 5)
            .unwrap();

        // A guard whose clock is before its start (test clocks) is unaffected.
        let t = Nip98ReplayGuard::with_start(Nip98GuardConfig::default(), start);
        t.admit(&verified("x", "k", 100, "GET"), None, 100).unwrap();
    }

    /// Second independent review, finding 4: hash maps never shrink on their own, so a
    /// flood's memory used to be held for the life of the process.
    #[test]
    fn a_purge_that_empties_the_guard_releases_map_capacity() {
        let g = Nip98ReplayGuard::new(Nip98GuardConfig::default());
        for i in 0..20_000u32 {
            // A distinct /48 (and so /64) per id: the review's worst case.
            let ip: IpAddr = std::net::Ipv6Addr::new(0x2001, 0xdb8, i as u16, 0, 0, 0, 0, 1).into();
            g.admit(
                &verified(&i.to_string(), &format!("k{i}"), 100, "GET"),
                Some(ip),
                100,
            )
            .unwrap();
        }
        let before = g.lock().entries.capacity();
        assert!(before >= 20_000);
        assert_eq!(g.purge_expired(1_000), 20_000);
        let s = g.lock();
        assert!(
            s.entries.capacity() <= SHRINK_FLOOR,
            "{}",
            s.entries.capacity()
        );
        assert!(s.keys.capacity() <= SHRINK_FLOOR);
        assert!(s.addresses.capacity() <= SHRINK_FLOOR);
        assert!(s.networks.capacity() <= SHRINK_FLOOR);
    }

    #[test]
    fn masked_addresses_never_name_a_host() {
        assert_eq!(Bucket::masked(ip("203.0.113.77").into()), "203.0.113.0/24");
        assert_eq!(
            Bucket::masked(ip("2001:db8:1:2:3::9").into()),
            "2001:db8:1::/48"
        );
        assert_eq!(Bucket::masked(ClientOrigin::Unknown), "unaddressed");
        assert_eq!(short_key(&"ab".repeat(32)), "abababab…");
    }

    /// Forgotten window ends: adjacent seconds join one range, the set never
    /// loses a second, and past the cap the gap joined is one wholly behind
    /// the reading before any gap ahead of it.
    #[test]
    fn forgotten_window_ends_only_grow_and_stay_bounded() {
        let mut s = State::default();
        for at in [100, 101, 103, 102, 99] {
            s.forget(at, 1_000);
        }
        assert_eq!(
            s.forgotten
                .iter()
                .map(|(&a, &b)| (a, b))
                .collect::<Vec<_>>(),
            vec![(99, 103)]
        );
        // A distant range ahead of the reading (a forward clock period).
        s.forget(50_000, 1_000);
        // Many isolated seconds behind the reading.
        let behind: Vec<u64> = (0..200).map(|k| 200 + 3 * k).collect();
        for &at in &behind {
            s.forget(at, 1_000);
        }
        assert!(s.forgotten.len() <= MAX_FORGOTTEN_RANGES);
        for at in behind
            .iter()
            .copied()
            .chain([99, 100, 101, 102, 103, 50_000])
        {
            assert!(s.forgotten_through(at).is_some(), "{at} was lost");
        }
        // The gap before the forward range is kept open.
        assert_eq!(s.forgotten_through(1_200), None);
        assert_eq!(s.forgotten_through(49_999), None);
        assert_eq!(s.forgotten_through(50_001), None);
    }
}
