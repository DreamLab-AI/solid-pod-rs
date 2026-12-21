//! Partitioned NIP-98 replay guard (SP-NIP98-REPLAY-FILL).
//!
//! # What the guard is for
//!
//! A NIP-98 event authorises one HTTP request. The verifier proves the event
//! is signed, for this URL and method, and inside the [`Nip98Window`](crate::auth::nip98::Nip98Window); it
//! keeps no state, so a captured `Authorization` header could be presented
//! again until it leaves the window. The guard remembers each accepted event
//! id until the event can no longer verify, and refuses a second sighting.
//! That is all it must do: stop a captured request being replayed inside its
//! window.
//!
//! # Why it is partitioned
//!
//! Its predecessor, [`crate::auth::replay::Nip98ReplayCache`], is one
//! bounded store shared by everyone. Valid signed events are cheap to make
//! (any key may sign, about 15,000 a second on one core), so about 82 a
//! second from fresh keys kept its default store full, and a full store
//! refused every NIP-98 login on the server. The guard instead keeps the
//! accounting in partitions, so that one party's volume can only exhaust its
//! own share:
//!
//! * **per signing key** ([`Nip98GuardConfig::max_per_key`](crate::auth::replay_guard::Nip98GuardConfig::max_per_key)): only the holder
//!   of a key can add ids under it, and a replay of someone else's event adds
//!   nothing (it is refused before it takes a slot), so nobody can fill
//!   another key's partition;
//! * **per client address** ([`Nip98GuardConfig::max_per_address`](crate::auth::replay_guard::Nip98GuardConfig::max_per_address): an IPv4
//!   address or an IPv6 /64) and **per client network**
//!   ([`Nip98GuardConfig::max_per_network`](crate::auth::replay_guard::Nip98GuardConfig::max_per_network): an IPv4 /24 or an IPv6 /48), so
//!   that a flood of fresh keys from one place fills only that place's share.
//!   The address must be the one the server trusts (the socket peer, or the
//!   last forwarded entry behind a configured trusted proxy); a guard given
//!   no address applies the key partition only.
//!
//! A full partition refuses only requests that fall in it, with
//! [`ReplayError::RateLimited`](crate::auth::replay_store::ReplayError::RateLimited) (an HTTP server answers `429` with
//! `Retry-After`), never with a refusal for everyone.
//!
//! # How long an id is kept
//!
//! An event verifies while `now <= created_at + max_age_secs`
//! ([`Nip98Window::valid_until`](crate::auth::nip98::Nip98Window::valid_until)), so its id is kept until then and no
//! longer: about 60 s for a client whose clock is right, at most
//! `max_future_secs + max_age_secs` (120 s at the default ±60 s window) for
//! an event dated ahead. Its predecessor kept every id for a fixed 122 s from
//! first sight. Expiry is judged on the same Unix clock the verifier uses, so
//! an id is never forgotten while its event still verifies.
//!
//! # The global bound, and what an eviction costs
//!
//! [`Nip98GuardConfig::max_entries`](crate::auth::replay_guard::Nip98GuardConfig::max_entries) bounds memory whatever the number of keys
//! and addresses. When it is reached the guard first drops expired ids; if
//! every id is still live it **evicts one**, and it chooses which: the id
//! nearest expiry within the **fullest client network** (the network
//! partition holding the most live ids; ids with no address form one network
//! of their own). An evicted id could be replayed for the rest of its window,
//! at most `valid_until - now` seconds and never more than the window. That
//! is the whole of the replay exposure the bound creates, and it falls as
//! follows:
//!
//! * An eviction needs `max_entries` live ids at once. Each address holds at
//!   most `max_per_address` and each network at most `max_per_network`, so
//!   reaching the bound takes at least `max_entries / max_per_network`
//!   networks (8 at the defaults) and `max_entries / max_per_address`
//!   addresses (32), every one of them already refused `429` for new ids
//!   while it holds its share. A party with fewer cannot trigger an eviction
//!   at all, at any rate.
//! * When it is triggered, the id taken is from the network holding the most
//!   ids, which during a flood is a flooding network: replaying a flooder's
//!   own event authenticates only as the flooder's key, which the flooder can
//!   do anyway by signing a new event. An honest id is taken only if the
//!   honest client's network holds at least as many live ids as every other
//!   network, so a flood must be spread over at least
//!   `max_entries / h` networks to reach one whose busiest honest network
//!   holds `h` ids (6,554 networks for a network with 10 live ids at the
//!   defaults), and the replay then also needs a captured copy of that
//!   honest request.
//!
//! The remaining exposure is an attacker with that many real networks (a
//! large botnet, or many IPv6 /48s): it can make an honest id replayable for
//! the rest of its window, and cannot lock anyone out by doing so. No honest
//! request is ever refused because the global bound was reached.
//!
//! # Git session tokens
//!
//! Stock git clients reuse one credential across the requests of a single
//! clone, fetch or push, so the git bridge signs method `*` and the
//! repository URL (`MatchPolicy::GitLenient`). [`Nip98ReplayGuard::admit_session`](crate::auth::replay_guard::Nip98ReplayGuard::admit_session)
//! accepts such an event up to [`Nip98GuardConfig::session_max_uses`](crate::auth::replay_guard::Nip98GuardConfig::session_max_uses) times
//! inside its window, and only from the client address of its first use; a
//! presentation from any other address is a replay. Any event not signed for
//! method `*` is single-use there too.
//!
//! # Tier limit
//!
//! Like its predecessor the guard is process-local: replicas share nothing,
//! and a restart forgets every id (the replay window reopens for at most one
//! window).

#![cfg(feature = "nip98-replay")]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::nip98::{Nip98Verified, Nip98Window};
pub use super::replay_store::{ReplayError, ReplayScope};

/// Default [`Nip98GuardConfig::max_entries`]: 65,536 live ids in all (a few
/// tens of MB at most). On-time clients keep an id about 60 s, so this holds
/// about 1,000 distinct NIP-98 requests a second before any eviction.
pub const DEFAULT_MAX_ENTRIES: usize = 65_536;

/// Default [`Nip98GuardConfig::max_per_key`]: 1,024 live ids per signing key,
/// about 17 requests a second sustained from one on-time client.
pub const DEFAULT_MAX_PER_KEY: usize = 1_024;

/// Default [`Nip98GuardConfig::max_per_address`]: 2,048 live ids per IPv4
/// address or IPv6 /64 (two busy clients behind one address).
pub const DEFAULT_MAX_PER_ADDRESS: usize = 2_048;

/// Default [`Nip98GuardConfig::max_per_network`]: 8,192 live ids per IPv4 /24
/// or IPv6 /48.
pub const DEFAULT_MAX_PER_NETWORK: usize = 8_192;

/// Default [`Nip98GuardConfig::session_max_uses`]: a git `*` token may serve
/// 32 requests (discovery, then the protocol's POST rounds).
pub const DEFAULT_SESSION_MAX_USES: u32 = 32;

/// Environment variable for [`Nip98GuardConfig::max_entries`]; the same name
/// the predecessor used for its single capacity.
pub const ENV_MAX_ENTRIES: &str = "SOLID_POD_NIP98_REPLAY_MAX_SIZE";
/// Environment variable for [`Nip98GuardConfig::max_per_key`].
pub const ENV_MAX_PER_KEY: &str = "SOLID_POD_NIP98_REPLAY_MAX_PER_KEY";
/// Environment variable for [`Nip98GuardConfig::max_per_address`].
pub const ENV_MAX_PER_ADDRESS: &str = "SOLID_POD_NIP98_REPLAY_MAX_PER_ADDRESS";
/// Environment variable for [`Nip98GuardConfig::max_per_network`].
pub const ENV_MAX_PER_NETWORK: &str = "SOLID_POD_NIP98_REPLAY_MAX_PER_NETWORK";
/// Environment variable for [`Nip98GuardConfig::session_max_uses`].
pub const ENV_SESSION_MAX_USES: &str = "SOLID_POD_NIP98_REPLAY_SESSION_MAX_USES";
/// The predecessor's TTL variable. The guard derives how long to keep an id
/// from the [`Nip98Window`], so this is ignored, with a warning when set.
pub const ENV_LEGACY_TTL_SECS: &str = "SOLID_POD_NIP98_REPLAY_TTL_SECS";

/// Shortest interval between two warnings of the same kind (a partition
/// full, or an eviction): under a flood each would otherwise log per request.
pub const GUARD_WARNING_INTERVAL: Duration = Duration::from_secs(60);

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
    /// Hard bound on live ids in all ([`DEFAULT_MAX_ENTRIES`]).
    pub max_entries: usize,
    /// Live ids per signing key ([`DEFAULT_MAX_PER_KEY`]).
    pub max_per_key: usize,
    /// Live ids per IPv4 address or IPv6 /64 ([`DEFAULT_MAX_PER_ADDRESS`]).
    pub max_per_address: usize,
    /// Live ids per IPv4 /24 or IPv6 /48 ([`DEFAULT_MAX_PER_NETWORK`]).
    pub max_per_network: usize,
    /// Uses of one git `*` session token ([`DEFAULT_SESSION_MAX_USES`]).
    pub session_max_uses: u32,
}

impl Default for Nip98GuardConfig {
    fn default() -> Self {
        Self {
            window: Nip98Window::DEFAULT,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_per_key: DEFAULT_MAX_PER_KEY,
            max_per_address: DEFAULT_MAX_PER_ADDRESS,
            max_per_network: DEFAULT_MAX_PER_NETWORK,
            session_max_uses: DEFAULT_SESSION_MAX_USES,
        }
    }
}

impl Nip98GuardConfig {
    /// The defaults, overridden by [`Nip98Window::from_env`] and the
    /// `ENV_*` variables of this module. An unparseable or zero value is
    /// ignored.
    #[must_use]
    pub fn from_env() -> Self {
        fn read<T: std::str::FromStr + PartialEq + Default>(name: &str, default: T) -> T {
            std::env::var(name)
                .ok()
                .and_then(|v| v.trim().parse::<T>().ok())
                .filter(|v| *v != T::default())
                .unwrap_or(default)
        }
        if std::env::var_os(ENV_LEGACY_TTL_SECS).is_some() {
            tracing::warn!(
                variable = ENV_LEGACY_TTL_SECS,
                "ignored: the NIP-98 replay guard keeps each event id until its event leaves the \
                 verification window (SOLID_POD_NIP98_MAX_AGE_SECS / SOLID_POD_NIP98_MAX_FUTURE_SECS)"
            );
        }
        let d = Self::default();
        Self {
            window: Nip98Window::from_env(),
            max_entries: read(ENV_MAX_ENTRIES, d.max_entries),
            max_per_key: read(ENV_MAX_PER_KEY, d.max_per_key),
            max_per_address: read(ENV_MAX_PER_ADDRESS, d.max_per_address),
            max_per_network: read(ENV_MAX_PER_NETWORK, d.max_per_network),
            session_max_uses: read(ENV_SESSION_MAX_USES, d.session_max_uses),
        }
    }

    fn normalised(mut self) -> Self {
        self.max_entries = self.max_entries.max(1);
        self.max_per_key = self.max_per_key.max(1);
        self.max_per_address = self.max_per_address.max(1);
        self.max_per_network = self.max_per_network.max(1);
        self.session_max_uses = self.session_max_uses.max(1);
        self
    }
}

/// Counters of a [`Nip98ReplayGuard`] since it was built
/// ([`Nip98ReplayGuard::stats`]). Each refusal and eviction is also logged at
/// `warn`, at most once per [`GUARD_WARNING_INTERVAL`] per kind, with keys
/// shortened to 8 hex digits and addresses to their network.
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
    /// Live ids evicted because the global bound was reached.
    pub evictions: u64,
}

/// An address bucket: `bits` is the address masked to `prefix` bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Bucket {
    v6: bool,
    prefix: u8,
    bits: u128,
}

impl Bucket {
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

    /// The bucket written as a prefix (`192.0.2.0/24`).
    fn label(self) -> String {
        if self.v6 {
            format!("{}/{}", std::net::Ipv6Addr::from(self.bits), self.prefix)
        } else {
            // A v4 bucket holds a masked 32-bit address.
            let v4 = u32::try_from(self.bits).unwrap_or(0);
            format!("{}/{}", std::net::Ipv4Addr::from(v4), self.prefix)
        }
    }

    /// A network bucket, or the ids with no address, written for a log line:
    /// safe to log, since it never names one host.
    fn network_label(network: Option<Self>) -> String {
        network.map_or_else(|| "unaddressed".into(), Self::label)
    }

    /// The network of `ip`, written for a log line.
    fn masked(ip: Option<IpAddr>) -> String {
        Self::network_label(ip.map(Self::network))
    }
}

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
    address: Option<Bucket>,
    /// `None` is the network of ids that came with no address.
    network: Option<Bucket>,
    /// `Some(uses)` for an id admitted as a git session token.
    session_uses: Option<u32>,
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
    Eviction,
}

#[derive(Debug, Default)]
struct State {
    entries: HashMap<String, Entry>,
    order: BTreeMap<Expiry, String>,
    keys: HashMap<Arc<str>, Partition>,
    addresses: HashMap<Bucket, Partition>,
    networks: HashMap<Option<Bucket>, Partition>,
    /// `(live ids, network)` for every network with live ids, so the fullest
    /// is the last element.
    network_load: BTreeSet<(usize, Option<Bucket>)>,
    seq: u64,
    stats: Nip98GuardStats,
    last_warning: [Option<Instant>; 4],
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

    fn set_load(&mut self, network: Option<Bucket>, before: usize, after: usize) {
        if before > 0 {
            self.network_load.remove(&(before, network));
        }
        if after > 0 {
            self.network_load.insert((after, network));
        }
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
        let net = self.networks.entry(entry.network).or_default();
        let before = net.live.len();
        net.live.insert(at);
        let after = net.live.len();
        self.set_load(entry.network, before, after);
        self.order.insert(at, id.clone());
        self.entries.insert(id, entry);
    }

    fn remove(&mut self, id: &str) -> Option<Entry> {
        let entry = self.entries.remove(id)?;
        let at = entry.at;
        self.order.remove(&at);
        if let Some(p) = self.keys.get_mut(&entry.key) {
            p.live.remove(&at);
            if p.live.is_empty() {
                self.keys.remove(&entry.key);
            }
        }
        if let Some(a) = entry.address {
            if let Some(p) = self.addresses.get_mut(&a) {
                p.live.remove(&at);
                if p.live.is_empty() {
                    self.addresses.remove(&a);
                }
            }
        }
        if let Some(p) = self.networks.get_mut(&entry.network) {
            let before = p.live.len();
            p.live.remove(&at);
            let after = p.live.len();
            if after == 0 {
                self.networks.remove(&entry.network);
            }
            self.set_load(entry.network, before, after);
        }
        Some(entry)
    }

    /// Drop every id whose event no longer verifies at `now`.
    fn purge(&mut self, now: u64) -> usize {
        let mut removed = 0;
        while let Some((&at, id)) = self.order.first_key_value() {
            if at.0 >= now {
                break;
            }
            let id = id.clone();
            self.remove(&id);
            removed += 1;
        }
        removed
    }

    /// Evict the id nearest expiry in the fullest network; returns its
    /// remaining validity in seconds and its network.
    fn evict_one(&mut self, now: u64) -> Option<(u64, Option<Bucket>)> {
        let &(_, network) = self.network_load.last()?;
        let at = *self.networks.get(&network)?.live.first()?;
        let id = self.order.get(&at)?.clone();
        let entry = self.remove(&id)?;
        self.stats.evictions = self.stats.evictions.saturating_add(1);
        Some((entry.at.0.saturating_sub(now), network))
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
}

impl Default for Nip98ReplayGuard {
    fn default() -> Self {
        Self::new(Nip98GuardConfig::default())
    }
}

impl Nip98ReplayGuard {
    /// A guard with `config` (each count raised to at least 1).
    #[must_use]
    pub fn new(config: Nip98GuardConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(State::default())),
            config: config.normalised(),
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
    pub fn purge_expired(&self, now: u64) -> usize {
        self.lock().purge(now)
    }

    /// Record a verified event as used.
    ///
    /// `verified` must come from a NIP-98 verification at `now` (Unix
    /// seconds) with [`Self::window`]; `client` is the address the server
    /// trusts for the request (never a forwarding header from an untrusted
    /// peer), or `None` when there is none.
    ///
    /// # Errors
    ///
    /// * [`ReplayError::Replayed`]: the id was already used inside its
    ///   window. A replay takes no slot.
    /// * [`ReplayError::RateLimited`]: the signing key's, address's or
    ///   network's partition is full; nothing was recorded.
    pub fn admit(
        &self,
        verified: &Nip98Verified,
        client: Option<IpAddr>,
        now: u64,
    ) -> Result<(), ReplayError> {
        self.admit_inner(verified, client, now, false)
    }

    /// [`Self::admit`] for the git bridge, where one event signed for method
    /// `*` serves the several requests of one git operation: such an event
    /// may be presented up to [`Nip98GuardConfig::session_max_uses`] times
    /// inside its window, and only from the address of its first use (or, when
    /// that use had no address, only with no address). An event signed for
    /// any other method is single-use, as with [`Self::admit`].
    ///
    /// # Errors
    ///
    /// As [`Self::admit`]; a re-use from another address, or past the limit,
    /// is [`ReplayError::Replayed`].
    pub fn admit_session(
        &self,
        verified: &Nip98Verified,
        client: Option<IpAddr>,
        now: u64,
    ) -> Result<(), ReplayError> {
        self.admit_inner(verified, client, now, verified.method == "*")
    }

    fn admit_inner(
        &self,
        verified: &Nip98Verified,
        client: Option<IpAddr>,
        now: u64,
        session: bool,
    ) -> Result<(), ReplayError> {
        let cfg = self.config;
        let address = client.map(Bucket::address);
        let network = client.map(Bucket::network);
        let mut guard = self.lock();
        // Borrow the fields separately (an entry and the counters together).
        let s = &mut *guard;
        s.purge(now);

        if let Some(e) = s.entries.get_mut(&verified.event_id) {
            let remaining = Duration::from_secs(e.at.0.saturating_sub(now).saturating_add(1));
            if let Some(uses) = e.session_uses.as_mut() {
                if session && e.address == address && *uses < cfg.session_max_uses {
                    *uses += 1;
                    s.stats.admitted = s.stats.admitted.saturating_add(1);
                    return Ok(());
                }
            }
            s.stats.replays_refused = s.stats.replays_refused.saturating_add(1);
            return Err(ReplayError::Replayed { ttl: remaining });
        }

        let key: Arc<str> = Arc::from(verified.pubkey.as_str());
        let refusal = if let Some(p) = full_partition(s.keys.get(&key), cfg.max_per_key) {
            Some((ReplayScope::Key, p.retry_after(now), Warning::Key))
        } else if let Some(p) =
            address.and_then(|a| full_partition(s.addresses.get(&a), cfg.max_per_address))
        {
            Some((ReplayScope::Address, p.retry_after(now), Warning::Address))
        } else {
            network
                .and_then(|n| full_partition(s.networks.get(&Some(n)), cfg.max_per_network))
                .map(|p| (ReplayScope::Network, p.retry_after(now), Warning::Network))
        };
        if let Some((scope, retry_after, kind)) = refusal {
            let counter = match scope {
                ReplayScope::Key => &mut s.stats.key_refusals,
                ReplayScope::Address => &mut s.stats.address_refusals,
                _ => &mut s.stats.network_refusals,
            };
            *counter = counter.saturating_add(1);
            let total = *counter;
            if s.warn_due(kind) {
                tracing::warn!(
                    scope = scope.as_str(),
                    key = %short_key(&key),
                    network = %Bucket::masked(client),
                    retry_after_secs = retry_after.as_secs(),
                    refusals_total = total,
                    "NIP-98 replay guard: partition full; refusing this partition's new credentials with 429"
                );
            }
            return Err(ReplayError::RateLimited { scope, retry_after });
        }

        if s.entries.len() >= cfg.max_entries {
            if let Some((remaining_secs, evicted_network)) = s.evict_one(now) {
                if s.warn_due(Warning::Eviction) {
                    tracing::warn!(
                        capacity = cfg.max_entries,
                        evicted_network = %Bucket::network_label(evicted_network),
                        replayable_for_secs = remaining_secs,
                        evictions_total = s.stats.evictions,
                        "NIP-98 replay guard: global bound reached; evicted the live id nearest expiry in the fullest network"
                    );
                }
            }
        }

        let valid_until = cfg.window.valid_until(verified.created_at).max(now);
        s.seq = s.seq.wrapping_add(1);
        let at = (valid_until, s.seq);
        s.insert(
            verified.event_id.clone(),
            Entry {
                at,
                key,
                address,
                network,
                session_uses: session.then_some(1),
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
    fn the_global_bound_evicts_nearest_expiry_in_the_fullest_network() {
        let g = Nip98ReplayGuard::new(cfg(4, 100, 100, 100));
        // Honest: one id from 198.51.100.0/24, the oldest of all.
        g.admit(&verified("honest", "h", 90, "GET"), ip("198.51.100.7"), 90)
            .unwrap();
        // Flood: three ids from 192.0.2.0/24.
        for (i, t) in [(1, 95), (2, 96), (3, 97)] {
            g.admit(
                &verified(&format!("f{i}"), &format!("k{i}"), t, "GET"),
                ip("192.0.2.1"),
                t,
            )
            .unwrap();
        }
        // Full: the next id evicts f1 (nearest expiry in the fullest network),
        // never the honest id, though the honest id is nearer expiry.
        g.admit(&verified("f4", "k4", 98, "GET"), ip("192.0.2.1"), 98)
            .unwrap();
        assert_eq!(g.len(), 4);
        assert_eq!(g.stats().evictions, 1);
        assert!(matches!(
            g.admit(&verified("honest", "h", 90, "GET"), ip("198.51.100.7"), 98),
            Err(ReplayError::Replayed { .. })
        ));
        // The evicted flooder id is the one that became re-presentable.
        assert!(g
            .admit(&verified("f1", "k1", 95, "GET"), ip("192.0.2.1"), 98)
            .is_ok());
    }

    #[test]
    fn expired_ids_are_dropped_before_anything_is_evicted() {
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

    #[test]
    fn masked_addresses_never_name_a_host() {
        assert_eq!(Bucket::masked(ip("203.0.113.77")), "203.0.113.0/24");
        assert_eq!(Bucket::masked(ip("2001:db8:1:2:3::9")), "2001:db8:1::/48");
        assert_eq!(Bucket::masked(None), "unaddressed");
        assert_eq!(short_key(&"ab".repeat(32)), "abababab…");
    }
}
