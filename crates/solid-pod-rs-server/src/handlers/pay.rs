//! Payment routing — wires the orphaned `solid-pod-rs` payment core onto
//! actix-web routes with JSS-parity request/response JSON.
//!
//! The order book ([`solid_pod_rs::trading::OrderBook`]), AMM pool
//! ([`solid_pod_rs::trading::AmmPool`]), and Web-Ledger balance/deposit
//! logic ([`solid_pod_rs::payments`]) are complete and unit-tested in the
//! library but were never reachable over HTTP. This module is Phase 0 of
//! the provenance/payment upgrade (see
//! `docs/design/provenance-upgrade-master-plan.md`, §"Phase 0"): it
//! *routes* that logic without re-implementing any of it.
//!
//! ## Storage abstraction
//!
//! All ledger reads/writes for these handlers flow through
//! [`StoragePaymentStore`], the server's `Arc<dyn Storage>`-backed
//! [`PaymentStore`] implementation — replacing the inline
//! `Storage::get`/`put` ledger plumbing that the WAC enforcement path
//! uses. The store also wires the previously-defined-but-never-called
//! replay protection (`check_replay`/`record_replay`) so an MRC20 deposit
//! cannot be credited twice.
//!
//! ## Mirrored JSS routes (`JavaScriptSolidServer/src/handlers/pay.js`)
//!
//! | Method | Route          | JSS source        |
//! |--------|----------------|-------------------|
//! | GET    | `/pay/.balance`| `pay.js:307-373`  |
//! | POST   | `/pay/.deposit`| `pay.js:384-438` (MRC20 only) |
//! | GET    | `/pay/.offers` | `pay.js:1176-…`   |
//! | POST   | `/pay/.sell`   | `pay.js:906-961`  |
//! | POST   | `/pay/.swap`   | `pay.js:964-1058` |
//! | GET    | `/pay/.pool`   | `pay.js:1060-…`   |
//! | POST   | `/pay/.pool`   | `pay.js:1080-1289`|
//!
//! ## Scope
//!
//! Deposits are MRC20-only and verified against the chain before any
//! credit. JSS's TXO deposit (`pay.js:440-474`) is deliberately not
//! mirrored: the Phase-0 stand-in that credited unverified TXOs is deleted
//! (ADR-2008 D6). The order-book / AMM model is the library's richer currency-pair
//! variant rather than JSS's single-MRC20-token model, so `.sell` /
//! `.swap` / `.pool` carry explicit currency fields.

use actix_web::{web, Error as ActixError, HttpRequest, HttpResponse};
use async_trait::async_trait;
use bytes::Bytes;
use serde::Deserialize;

use solid_pod_rs::bitcoin_tx::{
    anchor_proof_json, build_withdraw_voucher, parse_txo_voucher, transfer_token_with_key,
    MempoolBroadcast, DEFAULT_FEE_SATS,
};
use solid_pod_rs::mrc20::{bt_address, verify_mrc20_anchor_at, Mrc20State};
use solid_pod_rs::payments::{
    balance_response, payment_required_body, PaymentError, PaymentStore, ReceiptOutcome, WebLedger,
};
use solid_pod_rs::storage::Storage;
use solid_pod_rs::trading::{AmmPool, Exchange};
use solid_pod_rs::PodError;

use crate::mempool::MempoolHttpClient;
use crate::trail_store::{load_trail, save_trail, StoredTrail};
use crate::{agent_uri, AppState, WEBLEDGER_PATH};

// ---------------------------------------------------------------------------
// Chain → Bitcoin network mapping (JSS parity — pay.js:295, 489)
// ---------------------------------------------------------------------------

/// Map a chain id to the BIP-341 network string used by `mrc20::bt_address`.
/// Mirrors JSS: `btc`→`mainnet`, `tbtc3`→`testnet`, everything else
/// (`tbtc4`, `signet`, unknown) → `testnet4`.
fn network_for_chain(chain: &str) -> &'static str {
    match chain {
        "btc" => "mainnet",
        "tbtc3" => "testnet",
        _ => "testnet4",
    }
}

/// The chain a pod with no `chains` configured works on: `tbtc4`, the default
/// `/pay/.address` and `/pay/.withdraw-sats` have always named (JSS
/// `pay.js:779-790`), whose network is `testnet4`, the network of the default
/// mempool endpoint.
const DEFAULT_CHAIN: &str = "tbtc4";

/// The chain ids this pod accepts: the configured ones, or with none
/// configured, [`DEFAULT_CHAIN`] alone. An empty configuration never lets the
/// caller choose (SP-MRC20-FOLLOWUPS-PREEXISTING).
fn enabled_chains(config: &solid_pod_rs::payments::PayConfig) -> Vec<&str> {
    if config.chains.is_empty() {
        vec![DEFAULT_CHAIN]
    } else {
        config.chains.iter().map(|c| c.id.as_str()).collect()
    }
}

/// Whether `chain` is one of [`enabled_chains`].
fn chain_enabled(config: &solid_pod_rs::payments::PayConfig, chain: &str) -> bool {
    enabled_chains(config).contains(&chain)
}

/// Whether a deposit anchored on `network` is on one of [`enabled_chains`].
fn network_enabled(config: &solid_pod_rs::payments::PayConfig, network: &str) -> bool {
    enabled_chains(config)
        .into_iter()
        .any(|chain| network_for_chain(chain) == network)
}

// ---------------------------------------------------------------------------
// Canonical storage paths (JSS parity — PAY.md "Storage layout")
// ---------------------------------------------------------------------------

/// Seen TXO / MRC20 replay keys. JSS: `replay.json`.
const REPLAY_PATH: &str = "/.well-known/webledgers/replay.json";
/// Open sell orders (secondary market). JSS: `offers.json`.
const OFFERS_PATH: &str = "/.well-known/webledgers/offers.json";
/// AMM pool registry (reserves, LP shares, k). JSS: `pool.json`.
const POOL_PATH: &str = "/.well-known/webledgers/pool.json";
/// Canonical transaction document. All local payment state is committed with
/// one observer-atomic Storage::put; the legacy documents are compatibility
/// mirrors and are never authoritative after this document exists.
const PAYMENT_STATE_PATH: &str = "/.well-known/webledgers/state.json";

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct PaymentState {
    version: u64,
    ledger: WebLedger,
    replay: Vec<String>,
    order_book: solid_pod_rs::trading::OrderBook,
    exchange: Exchange,
    #[serde(default)]
    intents: Vec<PaymentIntent>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct PaymentIntent {
    txid: String,
    did: String,
    amount: u64,
    #[serde(default)]
    trail: Option<StoredTrail>,
}

// ---------------------------------------------------------------------------
// StoragePaymentStore — the PaymentStore impl over Arc<dyn Storage>
// ---------------------------------------------------------------------------

/// Why a debit for a WAC payment grant did not happen.
#[derive(Debug)]
pub(crate) enum ChargeError {
    /// The payment-state lock was not obtained (another process held it past
    /// the wait, or the backend failed): the request may be retried.
    Lock(crate::LockError),
    /// The ledger refused the debit or could not be read or written.
    Ledger(PaymentError),
}

/// [`PaymentStore`] backed by the server's [`Storage`] trait object.
///
/// This is the sole ledger read/write path for the payment handlers. The
/// authoritative document is the bundled state at [`PAYMENT_STATE_PATH`]
/// (`state.json`), which carries the Web Ledger, replay set, order book and
/// exchange together and is committed with one observer-atomic
/// `Storage::put`. The legacy per-concern documents ([`WEBLEDGER_PATH`],
/// [`REPLAY_PATH`], `OFFERS_PATH`, `POOL_PATH`) are written afterwards as
/// best-effort compatibility mirrors; reads consult them only as a
/// first-run bootstrap fallback when `state.json` is absent. A missing
/// state document (and missing legacy documents) is treated as an empty
/// ledger and empty replay set, so the first deposit provisions everything.
pub struct StoragePaymentStore<'a> {
    storage: &'a dyn Storage,
    ledger_name: String,
}

impl<'a> StoragePaymentStore<'a> {
    /// Atomically charge the canonical ledger for a WAC payment grant.
    pub(crate) async fn charge_access(&self, did: &str, cost: u64) -> Result<(), ChargeError> {
        self.charge_access_wait(did, cost, crate::CROSS_PROCESS_LOCK_WAIT)
            .await
    }

    /// [`Self::charge_access`], waiting at most `wait` for another process's
    /// payment-state lock.
    pub(crate) async fn charge_access_wait(
        &self,
        did: &str,
        cost: u64,
        wait: std::time::Duration,
    ) -> Result<(), ChargeError> {
        let _transaction = crate::lock_payment_state_wait(self.storage, wait)
            .await
            .map_err(ChargeError::Lock)?;
        let mut state = self.read_state().await.map_err(ChargeError::Ledger)?;
        state
            .ledger
            .charge(did, cost)
            .map_err(ChargeError::Ledger)?;
        self.commit_state(&mut state)
            .await
            .map_err(ChargeError::Ledger)
    }

    pub fn new(storage: &'a dyn Storage) -> Self {
        Self {
            storage,
            ledger_name: "Pod Credits".to_string(),
        }
    }

    async fn read_replay_set(&self) -> Result<Vec<String>, PaymentError> {
        match self.storage.get(REPLAY_PATH).await {
            Ok((bytes, _meta)) => serde_json::from_slice::<Vec<String>>(&bytes)
                .map_err(|e| PaymentError::Store(format!("malformed replay set: {e}"))),
            // No replay document yet → empty set.
            Err(PodError::NotFound(_)) => Ok(Vec::new()),
            Err(e) => Err(PaymentError::Store(e.to_string())),
        }
    }

    async fn write_replay_set(&self, set: &[String]) -> Result<(), PaymentError> {
        let body = serde_json::to_vec(set)
            .map_err(|e| PaymentError::Store(format!("serialise replay set: {e}")))?;
        self.storage
            .put(REPLAY_PATH, Bytes::from(body), "application/json")
            .await
            .map_err(|e| PaymentError::Store(e.to_string()))?;
        Ok(())
    }

    async fn read_legacy_ledger(&self) -> Result<WebLedger, PaymentError> {
        match self.storage.get(WEBLEDGER_PATH).await {
            Ok((bytes, _meta)) => serde_json::from_slice::<WebLedger>(&bytes)
                .map_err(|e| PaymentError::Store(format!("malformed ledger: {e}"))),
            Err(PodError::NotFound(_)) => Ok(WebLedger::new(&self.ledger_name)),
            Err(e) => Err(PaymentError::Store(e.to_string())),
        }
    }

    async fn read_state(&self) -> Result<PaymentState, PaymentError> {
        let state = self.read_state_unchecked().await?;
        // Teller `checkLedger`: a ledger with a genesis must carry its hash.
        state
            .ledger
            .check_genesis()
            .map_err(|e| PaymentError::Store(format!("ledger identity: {e}")))?;
        Ok(state)
    }

    async fn read_state_unchecked(&self) -> Result<PaymentState, PaymentError> {
        match self.storage.get(PAYMENT_STATE_PATH).await {
            Ok((bytes, _)) => {
                return serde_json::from_slice(&bytes)
                    .map_err(|e| PaymentError::Store(format!("malformed payment state: {e}")))
            }
            Err(PodError::NotFound(_)) => {}
            Err(e) => return Err(PaymentError::Store(e.to_string())),
        }
        Ok(PaymentState {
            version: 0,
            ledger: self.read_legacy_ledger().await?,
            replay: self.read_replay_set().await?,
            order_book: load_order_book(self.storage)
                .await
                .map_err(|e| PaymentError::Store(e.to_string()))?,
            exchange: load_exchange(self.storage)
                .await
                .map_err(|e| PaymentError::Store(e.to_string()))?,
            intents: Vec::new(),
        })
    }

    async fn commit_state(&self, state: &mut PaymentState) -> Result<(), PaymentError> {
        // Recovery snapshots carry public state only. Signing material remains
        // in the separately Control-gated issuer trail store.
        for intent in &mut state.intents {
            if let Some(trail) = &mut intent.trail {
                trail.privkey.clear();
            }
        }
        state.version = state.version.saturating_add(1);
        let body = serde_json::to_vec(state)
            .map_err(|e| PaymentError::Store(format!("serialise payment state: {e}")))?;
        self.storage
            .put(PAYMENT_STATE_PATH, Bytes::from(body), "application/json")
            .await
            .map_err(|e| PaymentError::Store(format!("commit payment state: {e}")))?;

        // Best-effort compatibility mirrors. A crash here cannot split the
        // authoritative state; subsequent reads always prefer state.json.
        let ledger = serde_json::to_vec(&state.ledger).unwrap_or_default();
        let _ = self
            .storage
            .put(WEBLEDGER_PATH, Bytes::from(ledger), "application/json")
            .await;
        let _ = self.write_replay_set(&state.replay).await;
        let offers = serde_json::to_vec(&state.order_book).unwrap_or_default();
        let _ = self
            .storage
            .put(OFFERS_PATH, Bytes::from(offers), "application/json")
            .await;
        let pools = serde_json::to_vec(&state.exchange).unwrap_or_default();
        let _ = self
            .storage
            .put(POOL_PATH, Bytes::from(pools), "application/json")
            .await;
        Ok(())
    }
}

fn raw_transaction_txid(raw_hex: &str) -> Result<String, PaymentError> {
    // Decoded, not hashed whole: a taproot spend carries a witness, which the
    // txid excludes.
    solid_pod_rs::bitcoin_tx::decode_tx_info(raw_hex).map(|tx| tx.txid)
}

/// Resolve durable intents left by a lost broadcast response or process
/// interruption. A definite 404 reverses the recorded payout; a known
/// transaction finalises its trail; transport/server ambiguity is retained
/// fail-closed. An intent whose debit predates payout receipts (no payout
/// recorded under its txid) is also retained, with a warning: the ledger
/// cannot restore a debit it has no receipt for, and dropping the intent
/// would lose the account's claim.
async fn recover_payment_intents(
    store: &StoragePaymentStore<'_>,
    storage: &std::sync::Arc<dyn Storage>,
    mempool: &MempoolHttpClient,
) -> Result<(), PaymentError> {
    let mut state = store.read_state().await?;
    if state.intents.is_empty() {
        return Ok(());
    }
    let mut remaining = Vec::new();
    let mut changed = false;
    for intent in std::mem::take(&mut state.intents) {
        match mempool.transaction_exists(&intent.txid).await {
            Ok(true) => {
                if let Some(trail) = &intent.trail {
                    // Only ever move the stored trail forward: a snapshot
                    // taken before a later advance must not roll its head back.
                    let current = load_trail(storage, &trail.ticker).await?.ok_or_else(|| {
                        PaymentError::Store("recovery issuer trail is missing".into())
                    })?;
                    let have = current.states.len();
                    if have < trail.states.len() {
                        if current.pubkey_base != trail.pubkey_base {
                            return Err(PaymentError::Store(
                                "recovery issuer identity changed".into(),
                            ));
                        }
                        let mut restored = trail.clone();
                        restored.privkey = current.privkey;
                        save_trail(storage, &restored).await?;
                    }
                }
                changed = true;
            }
            Ok(false) => match state.ledger.reverse_payout(&intent.txid) {
                Some(_) => changed = true,
                None => {
                    tracing::warn!(
                        txid = %intent.txid,
                        did = %intent.did,
                        amount = intent.amount,
                        "payment intent has no payout receipt; retained for operator review"
                    );
                    remaining.push(intent);
                }
            },
            Err(error) => {
                tracing::warn!(%error, txid = %intent.txid, "payment intent recovery remains pending");
                remaining.push(intent);
            }
        }
    }
    state.intents = remaining;
    if changed {
        store.commit_state(&mut state).await?;
    }
    Ok(())
}

#[async_trait(?Send)]
impl<'a> PaymentStore for StoragePaymentStore<'a> {
    async fn read_ledger(&self) -> Result<WebLedger, PaymentError> {
        Ok(self.read_state().await?.ledger)
    }

    async fn write_ledger(&self, ledger: &WebLedger) -> Result<(), PaymentError> {
        let mut state = self.read_state().await?;
        state.ledger = ledger.clone();
        self.commit_state(&mut state).await
    }

    async fn check_replay(&self, key: &str) -> Result<bool, PaymentError> {
        Ok(self.read_state().await?.replay.iter().any(|k| k == key))
    }

    async fn record_replay(&self, key: &str) -> Result<(), PaymentError> {
        let mut state = self.read_state().await?;
        if !state.replay.iter().any(|k| k == key) {
            state.replay.push(key.to_string());
            self.commit_state(&mut state).await?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Exchange persistence helpers (order book + AMM pools)
// ---------------------------------------------------------------------------

/// Load the order book from [`OFFERS_PATH`], or a fresh one if absent.
async fn load_order_book(
    storage: &dyn Storage,
) -> Result<solid_pod_rs::trading::OrderBook, ActixError> {
    match storage.get(OFFERS_PATH).await {
        Ok((bytes, _meta)) => serde_json::from_slice(&bytes).map_err(|e| {
            actix_web::error::ErrorInternalServerError(format!("malformed offers: {e}"))
        }),
        Err(_) => Ok(solid_pod_rs::trading::OrderBook::new()),
    }
}

/// Load the AMM pool registry from [`POOL_PATH`], or a fresh one if absent.
async fn load_exchange(storage: &dyn Storage) -> Result<Exchange, ActixError> {
    match storage.get(POOL_PATH).await {
        Ok((bytes, _meta)) => serde_json::from_slice(&bytes).map_err(|e| {
            actix_web::error::ErrorInternalServerError(format!("malformed pool: {e}"))
        }),
        Err(_) => Ok(Exchange::new()),
    }
}

// ---------------------------------------------------------------------------
// Shared auth + error helpers
// ---------------------------------------------------------------------------

/// JSS parity: every `/pay/*` route except `.info` and `.offers` requires
/// NIP-98 auth. Returns the authenticated `did:nostr:<pubkey>` or a 401
/// response body matching JSS (`pay.js:54`, `pay.js:122`).
// Returns the ready-to-send error response, the usual actix early-return
// shape; actix-web 4.18 grew `HttpResponse` past clippy's 128-byte threshold,
// and boxing it would only add a deref at every call site.
#[allow(clippy::result_large_err)]
async fn require_did(req: &HttpRequest) -> Result<String, HttpResponse> {
    require_did_with_body(req, None).await
}

// Returns the ready-to-send error response, the usual actix early-return
// shape; actix-web 4.18 grew `HttpResponse` past clippy's 128-byte threshold,
// and boxing it would only add a deref at every call site.
#[allow(clippy::result_large_err)]
async fn require_did_with_body(
    req: &HttpRequest,
    body: Option<&[u8]>,
) -> Result<String, HttpResponse> {
    let pubkey = crate::extract_pubkey_with_body(req, body)
        .await
        .map_err(|throttled| actix_web::ResponseError::error_response(&throttled))?;
    match agent_uri(pubkey.as_ref()) {
        Some(did) => Ok(did),
        None => Err(HttpResponse::Unauthorized()
            .json(serde_json::json!({ "error": "NIP-98 authentication required" }))),
    }
}

/// Map a [`PaymentError`] onto a JSS-shaped 4xx JSON response.
fn payment_error_response(err: PaymentError) -> HttpResponse {
    match err {
        PaymentError::InsufficientBalance { balance, cost } => {
            HttpResponse::PaymentRequired().json(payment_required_body(balance, cost))
        }
        PaymentError::Replay(msg) => HttpResponse::BadRequest()
            .json(serde_json::json!({ "error": format!("Replay: {msg}") })),
        PaymentError::InvalidTxo(msg) | PaymentError::InvalidState(msg) => {
            HttpResponse::BadRequest().json(serde_json::json!({ "error": msg }))
        }
        PaymentError::Store(msg) => HttpResponse::InternalServerError()
            .json(serde_json::json!({ "error": format!("payment store: {msg}") })),
    }
}

// ---------------------------------------------------------------------------
// GET /pay/.balance  (pay.js:307-373)
// ---------------------------------------------------------------------------

/// NIP-98 → `did:nostr` → Web-Ledger balance. JSON `{did, balance, cost, unit}`.
///
/// The balance is read from the ledger and nothing else: it is the caller's
/// satoshi entry as deposits and debits left it. There is no auto-detect
/// scan of the caller's deposit address (JSS `pay.js:307-373` scans the
/// chain here); a payment reaches the ledger only through
/// `POST /pay/.deposit`.
async fn handle_balance(
    req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ActixError> {
    let did = match require_did(&req).await {
        Ok(d) => d,
        Err(rsp) => return Ok(rsp),
    };

    let store = StoragePaymentStore::new(&*state.storage);
    let ledger = match store.read_ledger().await {
        Ok(l) => l,
        Err(e) => return Ok(payment_error_response(e)),
    };
    let balance = ledger.get_balance(&did);

    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .json(balance_response(&did, balance, state.pay_config.cost_sats)))
}

// ---------------------------------------------------------------------------
// POST /pay/.deposit  (MRC20 only — pay.js:384-438)
// ---------------------------------------------------------------------------

/// The `anchor` block of an MRC20 deposit — the portable proof needed to
/// re-derive the taproot address and check the chain (JSS `pay.js:402-411`).
#[derive(Debug, Deserialize)]
struct Mrc20AnchorBody {
    pubkey: String,
    #[serde(rename = "stateStrings")]
    state_strings: Vec<String>,
    #[serde(default)]
    network: Option<String>,
    /// The anchor coin, `txid:vout`. Named, it is the only coin walked, so
    /// dust at the public address cannot crowd it out.
    #[serde(default)]
    outpoint: Option<String>,
}

/// An MRC20 token deposit body: `{type:"mrc20", state, prevState, anchor}`
/// (JSS `pay.js:384-438`). `state`/`prevState` are full MRC20 states; the
/// `anchor` carries the issuer pubkey + state-string proof.
#[derive(Debug, Deserialize)]
struct Mrc20DepositBody {
    #[allow(dead_code)]
    #[serde(rename = "type")]
    kind: String,
    state: Mrc20State,
    #[serde(rename = "prevState")]
    prev_state: Mrc20State,
    anchor: Mrc20AnchorBody,
}

/// `POST /pay/.deposit`: an MRC20 token deposit
/// (`Content-Type: application/json`, `{type:"mrc20", …}`). The block-trail
/// anchor is verified against live mempool state via [`verify_mrc20_anchor`]
/// and [`MempoolHttpClient`], replay-guarded on the `JCS(state)` hash, and
/// only then is the verified transfer amount credited (JSS `pay.js:384-438`).
///
/// Every other body is refused with 501 and credits nothing. The former
/// Phase-0 TXO stand-in, which credited `(vout + 1) * 1000` sats for any
/// parseable `txid:vout` behind an operator flag, is deleted (ADR-2008 D6):
/// a pod must not carry a reachable free-money oracle, default-off or not.
async fn handle_deposit(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: Bytes,
) -> Result<HttpResponse, ActixError> {
    let did = match require_did_with_body(&req, Some(&body)).await {
        Ok(d) => d,
        Err(rsp) => return Ok(rsp),
    };
    // No payment lock here: the MRC20 path verifies against the network first
    // and takes the lock only for its read-check-credit-commit.
    if body_is_mrc20(&body) {
        return handle_mrc20_deposit(&did, &state, &body).await;
    }

    Ok(HttpResponse::NotImplemented().json(serde_json::json!({
        "error": "Only verified MRC20 deposits are accepted: POST a \
                  `{\"type\":\"mrc20\", …}` body. Unverified TXO deposits are not supported.",
    })))
}

// ---------------------------------------------------------------------------
// POST /pay/.deposit  (MRC20 path — pay.js:384-438, mrc20.js:279-335)
// ---------------------------------------------------------------------------

/// Cheap discriminator: does the body deserialise to an object whose
/// `type` is `"mrc20"`? Avoids committing to full `Mrc20DepositBody`
/// parsing for any other body. Any non-JSON / non-tagged body returns `false`.
fn body_is_mrc20(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("type")
                .and_then(|t| t.as_str())
                .map(|s| s.eq_ignore_ascii_case("mrc20"))
        })
        .unwrap_or(false)
}

/// The pod's issuer pubkey (66-char hex) — the key that anchors derive
/// against. Sourced from `pay_config.token.issuer`. `None` means MRC20
/// deposits / `/pay/.address` are not configured for this pod.
fn pod_issuer_pubkey(state: &AppState) -> Option<String> {
    state
        .pay_config
        .token
        .as_ref()
        .map(|t| t.issuer.clone())
        .filter(|p| !p.is_empty())
}

/// Verify an MRC20 token deposit and credit the verified transfer amount.
///
/// Flow (JSS `pay.js:384-438`, bound to this pod's token):
/// 1. require a token configured on the pod (`payAddress` parity);
/// 2. **issuer and ticker binding**: the trail must be anchored on the
///    configured issuer key (or one of `accepted_issuers`) and carry the
///    configured ticker. A self-issued trail with the right ticker is a
///    different token, refused 403; another ticker is refused 400;
/// 3. derive the authenticated beneficiary's address `bt_address(issuer, [did], net)`
///    — the `toAddress` transfers must target;
/// 4. **replay-guard** on `JCS(state)` (the shared replay set) so a
///    state can't be credited twice;
/// 5. [`verify_mrc20_anchor`] — state-chain integrity + taproot re-derivation
///    + a live mempool UTXO check via [`MempoolHttpClient`];
/// 6. **replay-guard on the anchor outpoint**: an outpoint already in the
///    ledger's deposit receipts is refused, so one coin never pays twice;
/// 7. credit the verified amount to the caller's `ticker` balance with
///    [`WebLedger::credit_by_outpoint`], never to the satoshi balance.
async fn handle_mrc20_deposit(
    did: &str,
    state: &AppState,
    body: &[u8],
) -> Result<HttpResponse, ActixError> {
    let deposit: Mrc20DepositBody = match serde_json::from_slice(body) {
        Ok(d) => d,
        Err(e) => {
            return Ok(HttpResponse::BadRequest()
                .json(serde_json::json!({ "error": format!("malformed mrc20 deposit: {e}") })))
        }
    };

    // (1) The pod must be configured to accept MRC20.
    let token = match state.pay_config.token.as_ref() {
        Some(t) if !t.issuer.is_empty() => t,
        _ => {
            return Ok(HttpResponse::BadRequest().json(serde_json::json!({
                "error": "MRC20 deposits not configured (no token issuer set)"
            })))
        }
    };
    let issuer = token.issuer.clone();

    // (2) Issuer and ticker binding: only this pod's token is credited.
    if !token.accepts_issuer(&deposit.anchor.pubkey) {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "MRC20 trail is not issued by this pod's token issuer",
            "issuer": issuer,
        })));
    }
    if deposit.state.ticker.as_deref() != Some(token.ticker.as_str()) {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error": format!("This pod accepts only {} deposits", token.ticker),
            "ticker": deposit.state.ticker,
        })));
    }

    let network = deposit
        .anchor
        .network
        .clone()
        .unwrap_or_else(|| "testnet4".to_string());

    // The pod's configured chains decide; with none configured, only the
    // default chain's network. The caller never chooses.
    if !network_enabled(&state.pay_config, &network) {
        return Ok(HttpResponse::BadRequest()
            .json(serde_json::json!({"error":"deposit network not configured"})));
    }
    // Bind the receipt to its authenticated beneficiary. A shared generic
    // address would make any public deposit proof a bearer credit claim.
    let to_address = match bt_address(&issuer, &[did.to_string()], &network) {
        Ok(a) => a,
        Err(e) => return Ok(payment_error_response(e)),
    };

    // (4) Replay guard on the canonical state hash, keyed
    // `mrc20:<sha256(JCS(state))>`. The prefix also keeps it distinct from
    // `txid:vout` keys the deleted TXO stand-in left in older replay sets.
    let state_value = match serde_json::to_value(&deposit.state) {
        Ok(v) => v,
        Err(e) => {
            return Ok(HttpResponse::BadRequest()
                .json(serde_json::json!({ "error": format!("serialize state: {e}") })))
        }
    };
    let state_hash = solid_pod_rs::mrc20::sha256_hex(&solid_pod_rs::mrc20::jcs(&state_value));
    let replay_key = format!("mrc20:{state_hash}");
    let store = StoragePaymentStore::new(&*state.storage);
    // An unlocked look, only to turn away a replayed or misconfigured request
    // before it costs mempool requests. The authoritative check is repeated
    // under the lock below.
    match store.read_state().await {
        Ok(snapshot) => {
            if let Some(response) =
                deposit_refusal(&snapshot, &token.ticker, &replay_key, &state_hash)
            {
                return Ok(response);
            }
        }
        Err(e) => return Ok(payment_error_response(e)),
    }

    // (5) Anchor verification against live mempool state. An explicit
    // `mempool_url` (tests → local fixture server) overrides the env-driven
    // default so the route never reaches mempool.space in CI.
    let mempool = mempool_client(state);
    let named = match deposit.anchor.outpoint.as_deref().map(parse_outpoint) {
        None => None,
        Some(Some(outpoint)) => Some(outpoint),
        Some(None) => {
            return Ok(HttpResponse::BadRequest().json(serde_json::json!({
                "error": "anchor outpoint must be `<64-hex txid>:<vout>`"
            })))
        }
    };
    let result = match verify_mrc20_anchor_at(
        &deposit.state,
        &deposit.prev_state,
        &to_address,
        &deposit.anchor.pubkey,
        &deposit.anchor.state_strings,
        &network,
        named.as_ref().map(|(t, v)| (t.as_str(), *v)),
        &mempool,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return Ok(payment_error_response(e)),
    };

    // (5b) Credit only a trail whose every mark is in a block. The anchor
    // walk accepts a head still in the mempool (an intact trail), but such a
    // transaction can be replaced (BIP-125 replace-by-fee) by one that spends
    // the same input and pays elsewhere, and a credit made against it would
    // outlive the coin. JSS credits on a mempool UTXO (`mrc20.js:315-327`);
    // this server waits for confirmation, and the same proof credits once it
    // has one (SP-MRC20-FOLLOWUPS-PREEXISTING).
    if !result.report.is_verified() {
        let pending = result
            .report
            .marks
            .iter()
            .find(|m| m.status.is_pending())
            .map(|m| format!("{}:{}", m.txid, m.vout));
        return Ok(HttpResponse::Conflict().json(serde_json::json!({
            "error": "MRC20 anchor not yet confirmed: repeat the deposit once its transaction is in a block",
            "pending": pending,
        })));
    }

    // Verified against the network without the payment lock; now take it, read
    // the ledger as it is, and repeat every replay check before crediting.
    let _transaction = crate::lock_payment_state(&*state.storage).await?;
    let mut payment_state = match store.read_state().await {
        Ok(state) => state,
        Err(e) => return Ok(payment_error_response(e)),
    };
    if let Some(response) = deposit_refusal(&payment_state, &token.ticker, &replay_key, &state_hash)
    {
        return Ok(response);
    }

    // (6) Replay guard on the anchor outpoint. Every UTXO at the derived
    // address is checked, so adding a second coin there cannot dodge the
    // guard; the verified UTXO is the deposit's receipt.
    if let Some(used) = result
        .utxos
        .iter()
        .find(|u| payment_state.ledger.has_deposit(&u.txid, u.vout))
    {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Replay: this anchor outpoint has already been credited",
            "outpoint": format!("{}:{}", used.txid, used.vout),
        })));
    }
    // The receipt is the UTXO whose trail was walked and verified, never an
    // arbitrary coin found at the address.
    let anchor = &result.anchor;

    // A fresh ledger is born with teller's genesis identity, its operator
    // the pod's issuer. A ledger that already holds anything keeps the
    // shape it has: its identity is not rewritten under live balances.
    if payment_state.ledger.genesis().is_none() && ledger_is_empty(&payment_state.ledger) {
        if let Some(fresh) = genesis_ledger(&issuer, &payment_state.ledger) {
            payment_state.ledger = fresh;
        }
    }

    // (7) Credit the verified amount to the ticker balance, then record the
    // state-hash replay key.
    match payment_state.ledger.credit_by_outpoint(
        did,
        &token.ticker,
        &anchor.txid,
        anchor.vout,
        result.amount,
    ) {
        Ok(ReceiptOutcome::Applied) => {}
        Ok(ReceiptOutcome::AlreadyApplied) => {
            return Ok(HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Replay: this anchor outpoint has already been credited",
                "outpoint": format!("{}:{}", anchor.txid, anchor.vout),
            })));
        }
        Err(e) => return Ok(payment_error_response(e)),
    }
    payment_state.replay.push(replay_key);
    if let Err(e) = store.commit_state(&mut payment_state).await {
        return Ok(payment_error_response(e));
    }

    let balance = payment_state
        .ledger
        .get_currency_balance(did, &token.ticker);
    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .json(serde_json::json!({
            "did": did,
            "deposited": result.amount,
            "ticker": result.ticker,
            "balance": balance,
            "unit": "token",
            "anchor": result.address,
            "outpoint": format!("{}:{}", anchor.txid, anchor.vout),
        })))
}

/// The refusal for a deposit the ledger cannot take: the ticker names the
/// satoshi balance, or this state hash was already used. `None` when it may
/// proceed.
fn deposit_refusal(
    payment_state: &PaymentState,
    ticker: &str,
    replay_key: &str,
    state_hash: &str,
) -> Option<HttpResponse> {
    if payment_state.ledger.is_sats_unit(ticker) {
        return Some(HttpResponse::InternalServerError().json(serde_json::json!({
            "error": "pay-token ticker names the satoshi balance; refusing to credit it"
        })));
    }
    if payment_state.replay.iter().any(|key| key == replay_key) {
        return Some(HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Replay: this state has already been used for a deposit",
            "state_hash": state_hash,
        })));
    }
    None
}

/// Read `txid:vout`, the txid 64 hex digits.
fn parse_outpoint(text: &str) -> Option<(String, u32)> {
    let (txid, vout) = text.split_once(':')?;
    (txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| {
            vout.parse::<u32>()
                .ok()
                .map(|v| (txid.to_ascii_lowercase(), v))
        })
        .flatten()
}

/// Whether a ledger holds nothing at all: no balances, deposits or payouts.
fn ledger_is_empty(ledger: &WebLedger) -> bool {
    ledger.entries().is_empty() && ledger.deposits().is_empty() && ledger.payouts().is_empty()
}

/// A fresh ledger with teller's genesis: operator `did:nostr:<x of issuer>`,
/// the existing ledger's name and unit, created now, one confirmation.
/// `None` when the issuer key has no x-only form (a malformed config).
fn genesis_ledger(issuer: &str, current: &WebLedger) -> Option<WebLedger> {
    let x = issuer.get(2..).filter(|_| issuer.len() == 66)?;
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let genesis = solid_pod_rs::payments::LedgerGenesis::new(
        x,
        &current.name,
        &current.default_currency,
        created,
        1,
    )
    .ok()?;
    WebLedger::with_genesis(genesis).ok()
}

// ---------------------------------------------------------------------------
// GET /pay/.address  (per-user tweaked deposit address — pay.js:286-305)
// ---------------------------------------------------------------------------

/// `?user=<did:nostr:…>&chain=<id>`. Both optional: without `user` the
/// generic pod deposit address is returned; without `chain` the first
/// configured chain (or `tbtc4`) is used.
#[derive(Debug, Deserialize)]
pub struct AddressQuery {
    user: Option<String>,
    chain: Option<String>,
}

/// Derive a deposit address (JSS `pay.js:286-305`). Public, no auth — it
/// returns only a derived address + the pod's issuer pubkey, never a
/// secret. The per-user address tweaks the issuer key by the user's DID
/// (`bt_address(issuer, [did], net)`), so funds sent there are
/// attributable to that user. This pod does not scan these addresses:
/// `/pay/.balance` reads the ledger only, and only `/pay/.deposit` credits.
async fn handle_address(
    state: web::Data<AppState>,
    query: web::Query<AddressQuery>,
) -> Result<HttpResponse, ActixError> {
    let issuer = match pod_issuer_pubkey(&state) {
        Some(p) => p,
        None => {
            return Ok(HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Deposit addresses not configured (no token issuer set)"
            })))
        }
    };

    // Chain: explicit query, else the first enabled chain (the first
    // configured one, else the default).
    let chain = query
        .chain
        .clone()
        .unwrap_or_else(|| enabled_chains(&state.pay_config)[0].to_string());

    // The requested chain must be enabled: configured, or with none
    // configured, the default. An address on any other chain would be one
    // `/pay/.deposit` refuses to credit.
    if !chain_enabled(&state.pay_config, &chain) {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error": format!("Chain not enabled: {chain}"),
            "enabledChains": enabled_chains(&state.pay_config),
        })));
    }

    let network = network_for_chain(&chain);

    // Optional per-user tweak. Validate the DID shape (JSS regex parity).
    let user = query.user.as_ref().map(|u| u.trim().to_lowercase());
    if let Some(u) = &user {
        if !is_valid_did_nostr(u) {
            return Ok(HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Invalid user DID. Expected: did:nostr:<64-hex>"
            })));
        }
    }

    let states: Vec<String> = match &user {
        Some(u) => vec![u.clone()],
        None => vec![],
    };
    let address = match bt_address(&issuer, &states, network) {
        Ok(a) => a,
        Err(e) => return Ok(payment_error_response(e)),
    };

    let mut response = serde_json::json!({
        "address": address,
        "chain": chain,
        "pubkey": issuer,
    });
    if let Some(u) = &user {
        response["user"] = serde_json::Value::String(u.clone());
    }
    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .json(response))
}

/// JSS parity (`pay.js:297`): `^did:nostr:[0-9a-f]{64}$`.
fn is_valid_did_nostr(did: &str) -> bool {
    if let Some(hex) = did.strip_prefix("did:nostr:") {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    } else {
        false
    }
}

// ---------------------------------------------------------------------------
// GET /pay/.offers  (public — pay.js:1176-…)
// ---------------------------------------------------------------------------

/// Public list of open sell orders. Optional `?sell=<cur>&buy=<cur>` filter.
#[derive(Debug, Deserialize)]
pub struct OffersQuery {
    sell: Option<String>,
    buy: Option<String>,
}

async fn handle_offers(
    state: web::Data<AppState>,
    query: web::Query<OffersQuery>,
) -> Result<HttpResponse, ActixError> {
    let store = StoragePaymentStore::new(&*state.storage);
    let book = store
        .read_state()
        .await
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?
        .order_book;
    let pair = match (query.sell.as_deref(), query.buy.as_deref()) {
        (Some(s), Some(b)) => Some((s, b)),
        _ => None,
    };
    let offers = book.list_offers(pair);
    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .json(offers))
}

// ---------------------------------------------------------------------------
// POST /pay/.sell  (create a sell order — pay.js:906-961)
// ---------------------------------------------------------------------------

/// Create-order request. The library's order book is currency-pair-based
/// (richer than JSS's single-token model), so the seller names both
/// currencies explicitly.
#[derive(Debug, Deserialize)]
struct SellBody {
    sell_currency: String,
    sell_amount: u64,
    buy_currency: String,
    price: u64,
}

async fn handle_sell(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: Bytes,
) -> Result<HttpResponse, ActixError> {
    let seller = match require_did_with_body(&req, Some(&body)).await {
        Ok(d) => d,
        Err(rsp) => return Ok(rsp),
    };
    let _transaction = crate::lock_payment_state(&*state.storage).await?;
    let body: SellBody = match serde_json::from_slice(&body) {
        Ok(body) => body,
        Err(_) => {
            return Ok(
                HttpResponse::BadRequest().json(serde_json::json!({"error": "Invalid JSON body"}))
            )
        }
    };

    if body.sell_amount == 0 || body.price == 0 {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Specify sell_amount (>0) and price (>0)"
        })));
    }

    let store = StoragePaymentStore::new(&*state.storage);
    let mut payment_state = match store.read_state().await {
        Ok(state) => state,
        Err(e) => return Ok(payment_error_response(e)),
    };
    let orders = payment_state.order_book.list_offers(None);
    if orders.len() >= 1024 || orders.iter().filter(|o| o.seller == seller).count() >= 32 {
        return Ok(HttpResponse::TooManyRequests()
            .json(serde_json::json!({"error":"order limit reached; cancel an existing order"})));
    }
    let reserved = orders
        .iter()
        .filter(|o| o.seller == seller && o.sell_currency == body.sell_currency)
        .try_fold(body.sell_amount, |sum, o| sum.checked_add(o.sell_amount));
    if reserved.is_none_or(|amount| {
        amount
            > payment_state
                .ledger
                .get_currency_balance(&seller, &body.sell_currency)
    }) {
        return Ok(HttpResponse::PaymentRequired()
            .json(serde_json::json!({"error":"insufficient unlisted balance"})));
    }
    let order = payment_state.order_book.create_order(
        &seller,
        &body.sell_currency,
        body.sell_amount,
        &body.buy_currency,
        body.price,
    );
    if let Err(e) = store.commit_state(&mut payment_state).await {
        return Ok(payment_error_response(e));
    }

    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .json(order))
}

// ---------------------------------------------------------------------------
// POST /pay/.swap  (execute against an open order — pay.js:964-1058)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct SwapBody {
    id: String,
}

async fn handle_cancel(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: Bytes,
) -> Result<HttpResponse, ActixError> {
    let seller = match require_did_with_body(&req, Some(&body)).await {
        Ok(did) => did,
        Err(response) => return Ok(response),
    };
    let Ok(request) = serde_json::from_slice::<SwapBody>(&body) else {
        return Ok(
            HttpResponse::BadRequest().json(serde_json::json!({"error":"Invalid JSON body"}))
        );
    };
    let _transaction = crate::lock_payment_state(&*state.storage).await?;
    let store = StoragePaymentStore::new(&*state.storage);
    let mut state = match store.read_state().await {
        Ok(state) => state,
        Err(e) => return Ok(payment_error_response(e)),
    };
    let order = match state.order_book.cancel_order(&request.id, &seller) {
        Ok(order) => order,
        Err(e) => return Ok(payment_error_response(e)),
    };
    if let Err(e) = store.commit_state(&mut state).await {
        return Ok(payment_error_response(e));
    }
    Ok(HttpResponse::Ok().json(order))
}

async fn handle_swap(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: Bytes,
) -> Result<HttpResponse, ActixError> {
    let buyer = match require_did_with_body(&req, Some(&body)).await {
        Ok(d) => d,
        Err(rsp) => return Ok(rsp),
    };
    let _transaction = crate::lock_payment_state(&*state.storage).await?;
    let body: SwapBody = match serde_json::from_slice(&body) {
        Ok(body) => body,
        Err(_) => {
            return Ok(
                HttpResponse::BadRequest().json(serde_json::json!({"error": "Invalid JSON body"}))
            )
        }
    };

    let store = StoragePaymentStore::new(&*state.storage);
    let mut payment_state = match store.read_state().await {
        Ok(state) => state,
        Err(e) => return Ok(payment_error_response(e)),
    };

    let result =
        match payment_state
            .order_book
            .execute_swap(&body.id, &buyer, &mut payment_state.ledger)
        {
            Ok(r) => r,
            Err(e) => return Ok(payment_error_response(e)),
        };

    // Persist the mutated ledger (via the PaymentStore) and the order book.
    if let Err(e) = store.commit_state(&mut payment_state).await {
        return Ok(payment_error_response(e));
    }

    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .json(serde_json::json!({
            "swapped": result.amount_out,
            "paid": result.amount_in,
            "fee": result.fee,
            "buyer": buyer,
            "new_balance_in": result.new_balance_in,
            "new_balance_out": result.new_balance_out,
        })))
}

// ---------------------------------------------------------------------------
// GET /pay/.pool  (public AMM state — pay.js:1060-…)
// ---------------------------------------------------------------------------

/// Optional `?a=<cur>&b=<cur>` selects a specific pool. Without it, returns
/// the registry of all pools.
#[derive(Debug, Deserialize)]
pub struct PoolQuery {
    a: Option<String>,
    b: Option<String>,
}

async fn handle_pool_get(
    state: web::Data<AppState>,
    query: web::Query<PoolQuery>,
) -> Result<HttpResponse, ActixError> {
    let store = StoragePaymentStore::new(&*state.storage);
    let exchange = store
        .read_state()
        .await
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?
        .exchange;
    match (query.a.as_deref(), query.b.as_deref()) {
        (Some(a), Some(b)) => match exchange.get_pool(a, b) {
            Some(pool) => Ok(HttpResponse::Ok()
                .content_type("application/json")
                .json(pool.pool_info())),
            None => Ok(HttpResponse::Ok().content_type("application/json").json(
                serde_json::json!({ "currency_a": a, "currency_b": b, "reserve_a": 0, "reserve_b": 0, "total_shares": 0 }),
            )),
        },
        _ => {
            let infos: Vec<serde_json::Value> =
                exchange.pools.values().map(|p| p.pool_info()).collect();
            Ok(HttpResponse::Ok()
                .content_type("application/json")
                .json(infos))
        }
    }
}

// ---------------------------------------------------------------------------
// POST /pay/.pool  (AMM ops — pay.js:1080-1289)
// ---------------------------------------------------------------------------

/// AMM operation. `action` is one of `swap`, `add-liquidity`,
/// `remove-liquidity`. The currency pair is always explicit (library's
/// multi-pool model).
#[derive(Debug, Deserialize)]
struct PoolOpBody {
    action: String,
    currency_a: String,
    currency_b: String,
    #[serde(default)]
    amount_a: u64,
    #[serde(default)]
    amount_b: u64,
    #[serde(default)]
    shares: u64,
    #[serde(default)]
    from_currency: Option<String>,
    #[serde(default)]
    amount_in: u64,
    #[serde(default)]
    fee_bps: Option<u64>,
}

async fn handle_pool_post(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: Bytes,
) -> Result<HttpResponse, ActixError> {
    let provider = match require_did_with_body(&req, Some(&body)).await {
        Ok(d) => d,
        Err(rsp) => return Ok(rsp),
    };
    let _transaction = crate::lock_payment_state(&*state.storage).await?;
    let body: PoolOpBody = match serde_json::from_slice(&body) {
        Ok(body) => body,
        Err(_) => {
            return Ok(
                HttpResponse::BadRequest().json(serde_json::json!({"error": "Invalid JSON body"}))
            )
        }
    };

    let store = StoragePaymentStore::new(&*state.storage);
    let mut payment_state = match store.read_state().await {
        Ok(state) => state,
        Err(e) => return Ok(payment_error_response(e)),
    };
    let fee_bps = body.fee_bps.unwrap_or(AmmPool::DEFAULT_FEE_BPS);
    if fee_bps >= 10_000 {
        return Ok(HttpResponse::BadRequest()
            .json(serde_json::json!({"error":"fee_bps must be below 10000"})));
    }

    let response = match body.action.as_str() {
        "add-liquidity" => {
            let pool = payment_state.exchange.get_or_create_pool(
                &body.currency_a,
                &body.currency_b,
                fee_bps,
            );
            let (amount_a, amount_b) = if pool.currency_a == body.currency_a {
                (body.amount_a, body.amount_b)
            } else {
                (body.amount_b, body.amount_a)
            };
            match pool.add_liquidity(&provider, amount_a, amount_b, &mut payment_state.ledger) {
                Ok(issued) => {
                    let mut deposited = serde_json::Map::new();
                    deposited.insert(body.currency_a.clone(), body.amount_a.into());
                    deposited.insert(body.currency_b.clone(), body.amount_b.into());
                    serde_json::json!({
                        "action": "add-liquidity",
                        "shares": issued,
                        "deposited": deposited,
                        "total_shares": pool.total_shares,
                        "reserve_a": pool.reserve_a,
                        "reserve_b": pool.reserve_b,
                    })
                }
                Err(e) => return Ok(payment_error_response(e)),
            }
        }
        "remove-liquidity" => {
            let pool = match payment_state
                .exchange
                .get_pool(&body.currency_a, &body.currency_b)
            {
                Some(_) => payment_state.exchange.get_or_create_pool(
                    &body.currency_a,
                    &body.currency_b,
                    fee_bps,
                ),
                None => {
                    return Ok(HttpResponse::BadRequest()
                        .json(serde_json::json!({ "error": "Pool has no liquidity" })))
                }
            };
            match pool.remove_liquidity(&provider, body.shares, &mut payment_state.ledger) {
                Ok((got_a, got_b)) => {
                    let mut withdrawn = serde_json::Map::new();
                    withdrawn.insert(body.currency_a.clone(), got_a.into());
                    withdrawn.insert(body.currency_b.clone(), got_b.into());
                    serde_json::json!({
                        "action": "remove-liquidity",
                        "withdrawn": withdrawn,
                        "total_shares": pool.total_shares,
                        "reserve_a": pool.reserve_a,
                        "reserve_b": pool.reserve_b,
                    })
                }
                Err(e) => return Ok(payment_error_response(e)),
            }
        }
        "swap" => {
            let from = match body.from_currency.as_deref() {
                Some(f) => f.to_string(),
                None => {
                    return Ok(HttpResponse::BadRequest().json(
                        serde_json::json!({ "error": "Specify from_currency for a pool swap" }),
                    ))
                }
            };
            let pool = match payment_state
                .exchange
                .get_pool(&body.currency_a, &body.currency_b)
            {
                Some(_) => payment_state.exchange.get_or_create_pool(
                    &body.currency_a,
                    &body.currency_b,
                    fee_bps,
                ),
                None => {
                    return Ok(HttpResponse::BadRequest()
                        .json(serde_json::json!({ "error": "Pool has no liquidity" })))
                }
            };
            match pool.swap(&provider, &from, body.amount_in, &mut payment_state.ledger) {
                Ok(result) => serde_json::json!({
                    "action": "swap",
                    "amount_in": result.amount_in,
                    "amount_out": result.amount_out,
                    "fee": result.fee,
                    "new_balance_in": result.new_balance_in,
                    "new_balance_out": result.new_balance_out,
                    "reserve_a": pool.reserve_a,
                    "reserve_b": pool.reserve_b,
                }),
                Err(e) => return Ok(payment_error_response(e)),
            }
        }
        other => {
            return Ok(HttpResponse::BadRequest().json(serde_json::json!({
                "error": format!("Unknown action '{other}' (want swap | add-liquidity | remove-liquidity)")
            })));
        }
    };

    // Persist mutated ledger (via PaymentStore) + pool registry.
    if let Err(e) = store.commit_state(&mut payment_state).await {
        return Ok(payment_error_response(e));
    }

    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .json(response))
}

// ---------------------------------------------------------------------------
// Phase 4 — Bitcoin write-side routes: /pay/.buy, /pay/.withdraw,
// /pay/.withdraw-sats (JSS pay.js:553-898, token.js mint/transfer/build).
// ---------------------------------------------------------------------------

/// Build the mempool transport: the test override (`state.mempool_url`,
/// pointing at a fixture HTTP origin) or the env-driven testnet4 default.
/// `MempoolHttpClient` implements both [`solid_pod_rs::mrc20::MempoolLookup`]
/// (UTXO/scriptPubKey reads) and [`MempoolBroadcast`] (tx broadcast).
fn mempool_client(state: &AppState) -> MempoolHttpClient {
    match &state.mempool_url {
        Some(url) => MempoolHttpClient::new(url.clone()),
        None => MempoolHttpClient::from_env(),
    }
}

/// The portable anchor proof returned alongside a `.buy` / `.withdraw`
/// transfer (JSS `pay.js:647-656`): the state, the prev state, and the
/// `{pubkey, stateStrings, network}` anchor needed to independently verify the
/// derived taproot address against the chain.
fn transfer_proof_json(
    state: &Mrc20State,
    prev_state: &Mrc20State,
    trail: &solid_pod_rs::mrc20::Mrc20Trail,
) -> serde_json::Value {
    serde_json::json!({
        "state": state,
        "prevState": prev_state,
        "anchor": anchor_proof_json(trail),
    })
}

/// Shared `.buy` / `.withdraw` body — both move `payToken` tokens to the
/// authenticated buyer/withdrawer against their sat balance, differing only in
/// how the token amount is derived (buy: `amount`/`sats`; withdraw:
/// `tokens`/`sats`/`all`).
#[derive(Debug, Deserialize, Default)]
struct TokenMoveBody {
    #[serde(default)]
    ticker: Option<String>,
    #[serde(default)]
    amount: Option<u64>,
    #[serde(default)]
    sats: Option<u64>,
    #[serde(default)]
    tokens: Option<u64>,
    #[serde(default)]
    all: Option<bool>,
}

/// How long a token transfer waits for the trail while holding the payment
/// lock before answering 503, so one slow anchor cannot stall every payment
/// endpoint behind it.
const TRAIL_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Execute the token transfer + ledger debit shared by `.buy`/`.withdraw`.
///
/// Loads the trail, runs [`transfer_token_with_key`] (reusing the chained-key
/// crypto), broadcasts the tx, persists the appended trail, debits `sat_cost`
/// from the user's ledger entry, and returns `(txid, proof, new_balance)`.
/// Fail-closed: if the broadcast or persistence fails the ledger is NOT
/// debited (debit happens only after a successful broadcast, matching JSS
/// ordering at `pay.js:636-637,740-741`).
// Returns the ready-to-send error response, the usual actix early-return
// shape; actix-web 4.18 grew `HttpResponse` past clippy's 128-byte threshold,
// and boxing it would only add a deref at every call site.
#[allow(clippy::result_large_err)]
async fn execute_token_transfer(
    state: &AppState,
    ticker: &str,
    buyer_pubkey: &str,
    did: &str,
    token_amount: u64,
    sat_cost: u64,
) -> Result<(String, serde_json::Value, u64), HttpResponse> {
    let storage = &state.storage;
    let mempool = mempool_client(state);

    // One advance of this trail at a time: the anchorer takes the same lock.
    // The caller holds the global payment lock, so a slow anchor must not be
    // waited out here: past `TRAIL_LOCK_WAIT` the request is told to retry.
    let _trail_lock = match tokio::time::timeout(
        TRAIL_LOCK_WAIT,
        crate::trail_store::lock_path(&crate::trail_store::trail_path(ticker)),
    )
    .await
    {
        Ok(guard) => guard,
        Err(_) => {
            return Err(HttpResponse::ServiceUnavailable()
                .insert_header(("Retry-After", TRAIL_LOCK_WAIT.as_secs().max(1).to_string()))
                .json(serde_json::json!({
                    "error": "The trail is busy with another transaction; retry shortly"
                })));
        }
    };
    // A payout that landed moves the head first; then an anchor that was
    // broadcast but not saved is settled, before this transfer spends the
    // trail's head.
    let store = StoragePaymentStore::new(&**storage);
    if let Err(error) = recover_payment_intents(&store, storage, &mempool).await {
        return Err(payment_error_response(error));
    }
    if let Err(e) = crate::mempool::settle_trail_intent(&mempool, storage, ticker).await {
        return Err(HttpResponse::InternalServerError()
            .json(serde_json::json!({"error": format!("Transfer failed: {e}")})));
    }

    // Load the trail (must be minted on this pod).
    let mut stored = match load_trail(storage, ticker).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return Err(HttpResponse::InternalServerError().json(serde_json::json!({
                "error": format!("Token {ticker} not minted on this pod")
            })));
        }
        Err(e) => return Err(payment_error_response(e)),
    };

    let public = stored.to_public();
    let prev_state = match public.states.last() {
        Some(s) => s.clone(),
        None => {
            return Err(HttpResponse::InternalServerError()
                .json(serde_json::json!({"error": "Trail has no states"})));
        }
    };

    // Build the transfer (issuer → buyer pubkey). The issuer secret comes from
    // the stored trail file (never the public type).
    let update = match transfer_token_with_key(
        &public,
        &stored.privkey,
        None,
        buyer_pubkey,
        token_amount,
        DEFAULT_FEE_SATS,
        &mempool,
    )
    .await
    {
        Ok(u) => u,
        Err(e) => {
            return Err(HttpResponse::InternalServerError()
                .json(serde_json::json!({"error": format!("Transfer failed: {e}")})));
        }
    };

    // Prepare one durable debit + recovery intent before the irreversible
    // broadcast. A lost HTTP response is ambiguous, so recovery queries the
    // locally-computed txid instead of immediately returning the balance.
    let expected_txid = match raw_transaction_txid(&update.tx.raw_hex) {
        Ok(txid) => txid,
        Err(error) => return Err(payment_error_response(error)),
    };
    let mut appended = update.trail.clone();
    appended.current_txid = expected_txid.clone();
    stored.merge_public(&appended);
    stored.current_txid = expected_txid.clone();
    stored.current_vout = 0;

    let mut payment_state = match store.read_state().await {
        Ok(state) => state,
        Err(error) => return Err(payment_error_response(error)),
    };
    if let Err(error) = debit_payout(&mut payment_state.ledger, did, sat_cost, &expected_txid) {
        return Err(payment_error_response(error));
    }
    payment_state.intents.push(PaymentIntent {
        txid: expected_txid.clone(),
        did: did.to_string(),
        amount: sat_cost,
        trail: Some(stored.clone()),
    });
    if let Err(error) = store.commit_state(&mut payment_state).await {
        return Err(payment_error_response(error));
    }

    let txid = match mempool.broadcast_tx(&update.tx.raw_hex).await {
        Ok(t) => t,
        Err(e) => {
            return Err(HttpResponse::InternalServerError().json(
                serde_json::json!({"error": format!("Broadcast outcome pending recovery: {e}")}),
            ));
        }
    };
    if txid != expected_txid {
        return Err(HttpResponse::InternalServerError().json(serde_json::json!({
            "error": "Mempool returned a transaction id that does not match the signed transaction"
        })));
    }
    if let Err(e) = save_trail(storage, &stored).await {
        return Err(payment_error_response(e));
    }
    payment_state
        .intents
        .retain(|intent| intent.txid != expected_txid);
    if let Err(e) = store.commit_state(&mut payment_state).await {
        return Err(payment_error_response(e));
    }
    let new_balance = payment_state.ledger.get_balance(did);

    let proof = transfer_proof_json(&update.state, &prev_state, &appended);
    Ok((txid, proof, new_balance))
}

/// Debit `amount` sats against the payout `txid`, refusing a payout id the
/// ledger has already applied (the same signed transaction twice).
fn debit_payout(
    ledger: &mut WebLedger,
    did: &str,
    amount: u64,
    txid: &str,
) -> Result<(), PaymentError> {
    match ledger.debit_by_payout(did, amount, txid)? {
        ReceiptOutcome::Applied => Ok(()),
        ReceiptOutcome::AlreadyApplied => Err(PaymentError::Replay(format!(
            "payout {txid} has already been debited"
        ))),
    }
}

/// POST `/pay/.buy` — primary market: buy `payToken` tokens with sats
/// (JSS `pay.js:553-657`).
async fn handle_buy(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: Bytes,
) -> Result<HttpResponse, ActixError> {
    let did = match require_did_with_body(&req, Some(&body)).await {
        Ok(d) => d,
        Err(rsp) => return Ok(rsp),
    };
    let _transaction = crate::lock_payment_state(&*state.storage).await?;
    let buyer_pubkey = match did.strip_prefix("did:nostr:") {
        Some(pk) => pk.to_string(),
        None => {
            return Ok(HttpResponse::Unauthorized().json(serde_json::json!({
                "error": "NIP-98 authentication required"
            })))
        }
    };

    let token_cfg = match &state.pay_config.token {
        Some(t) => t.clone(),
        None => {
            return Ok(HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Primary market not configured (no pay-token set)"
            })));
        }
    };
    let pay_token = token_cfg.ticker.clone();
    let pay_rate = token_cfg.rate.max(1);

    let req_body: TokenMoveBody = serde_json::from_slice(&body).unwrap_or_default();
    let ticker = req_body.ticker.clone().unwrap_or_else(|| pay_token.clone());
    if ticker != pay_token {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error": format!("This pod only sells {pay_token}")
        })));
    }

    // amount (tokens to buy) or sats (sats to spend) — JSS `pay.js:580-592`.
    let (token_amount, sat_cost) = if let Some(a) = req_body.amount {
        let Some(cost) = a.checked_mul(pay_rate) else {
            return Ok(HttpResponse::BadRequest()
                .json(serde_json::json!({"error":"token price overflow"})));
        };
        (a, cost)
    } else if let Some(s) = req_body.sats {
        (s / pay_rate, (s / pay_rate) * pay_rate)
    } else {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Specify amount (tokens to buy) or sats (sats to spend)",
            "rate": pay_rate, "unit": "sat/token"
        })));
    };
    if token_amount == 0 {
        return Ok(HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "Amount must be positive"})));
    }

    // Balance check (JSS `pay.js:602-614`).
    let store = StoragePaymentStore::new(&*state.storage);
    let balance = match store.read_ledger().await {
        Ok(l) => l.get_balance(&did),
        Err(e) => return Ok(payment_error_response(e)),
    };
    if balance < sat_cost {
        return Ok(HttpResponse::PaymentRequired().json(serde_json::json!({
            "error": "Insufficient sat balance",
            "balance": balance, "cost": sat_cost, "rate": pay_rate,
            "deposit": "/pay/.deposit"
        })));
    }

    match execute_token_transfer(
        &state,
        &pay_token,
        &buyer_pubkey,
        &did,
        token_amount,
        sat_cost,
    )
    .await
    {
        Ok((txid, proof, new_balance)) => Ok(HttpResponse::Ok().json(serde_json::json!({
            "bought": token_amount, "ticker": pay_token, "cost": sat_cost,
            "rate": pay_rate, "balance": new_balance, "unit": "sat",
            "txid": txid, "proof": proof
        }))),
        Err(rsp) => Ok(rsp),
    }
}

/// POST `/pay/.withdraw` — withdraw a sat balance as portable `payToken`
/// tokens with an MRC20 proof (JSS `pay.js:659-761`).
async fn handle_withdraw(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: Bytes,
) -> Result<HttpResponse, ActixError> {
    let did = match require_did_with_body(&req, Some(&body)).await {
        Ok(d) => d,
        Err(rsp) => return Ok(rsp),
    };
    let _transaction = crate::lock_payment_state(&*state.storage).await?;
    let user_pubkey = match did.strip_prefix("did:nostr:") {
        Some(pk) => pk.to_string(),
        None => {
            return Ok(HttpResponse::Unauthorized().json(serde_json::json!({
                "error": "NIP-98 authentication required"
            })))
        }
    };

    let token_cfg = match &state.pay_config.token {
        Some(t) => t.clone(),
        None => {
            return Ok(HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Withdrawal not configured (no pay-token set)"
            })));
        }
    };
    let pay_token = token_cfg.ticker.clone();
    let pay_rate = token_cfg.rate.max(1);

    let req_body: TokenMoveBody = serde_json::from_slice(&body).unwrap_or_default();

    let store = StoragePaymentStore::new(&*state.storage);
    let balance = match store.read_ledger().await {
        Ok(l) => l.get_balance(&did),
        Err(e) => return Ok(payment_error_response(e)),
    };

    // all / sats / tokens — JSS `pay.js:688-705`.
    let (token_amount, sat_cost) = if req_body.all.unwrap_or(false) {
        (balance / pay_rate, (balance / pay_rate) * pay_rate)
    } else if let Some(s) = req_body.sats {
        (s / pay_rate, (s / pay_rate) * pay_rate)
    } else if let Some(t) = req_body.tokens {
        let Some(cost) = t.checked_mul(pay_rate) else {
            return Ok(HttpResponse::BadRequest()
                .json(serde_json::json!({"error":"token price overflow"})));
        };
        (t, cost)
    } else {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Specify tokens, sats, or all: true",
            "balance": balance, "rate": pay_rate, "unit": "sat/token"
        })));
    };
    if token_amount == 0 {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Nothing to withdraw", "balance": balance, "rate": pay_rate
        })));
    }
    if balance < sat_cost {
        return Ok(HttpResponse::PaymentRequired().json(serde_json::json!({
            "error": "Insufficient balance", "balance": balance,
            "cost": sat_cost, "rate": pay_rate
        })));
    }

    match execute_token_transfer(
        &state,
        &pay_token,
        &user_pubkey,
        &did,
        token_amount,
        sat_cost,
    )
    .await
    {
        Ok((txid, proof, new_balance)) => Ok(HttpResponse::Ok().json(serde_json::json!({
            "withdrawn": token_amount, "ticker": pay_token, "cost": sat_cost,
            "rate": pay_rate, "balance": new_balance, "unit": "sat",
            "txid": txid, "proof": proof
        }))),
        Err(rsp) => Ok(rsp),
    }
}

/// `/pay/.withdraw-sats` request body — withdraw `amount` sats as a fresh TXO
/// voucher, funded by a pod-supplied funding voucher (JSS `pay.js:763-898`).
///
/// JSS draws funding from a pod-side UTXO pool (`loadUtxos`/`saveUtxos`). This
/// crate has no such pool, so the operator supplies the funding output as a
/// `txo:` voucher in `funding` (the pod's sat reserve), and the handler emits a
/// new voucher paying `amount` to a freshly-generated key, with change back to
/// the pod key. The crypto deliverable — voucher-tx build + new voucher minting
/// — is identical to JSS `token.js`.
#[derive(Debug, Deserialize)]
struct WithdrawSatsBody {
    amount: u64,
    #[serde(default)]
    chain: Option<String>,
    /// Funding voucher (`txo:<chain>:<txid>:<vout>?amount=<sats>&key=<hex>`)
    /// controlling the pod's sat reserve to spend from.
    funding: String,
}

/// POST `/pay/.withdraw-sats` — withdraw sats as a TXO voucher (JSS
/// `pay.js:763-898`, `token.js` voucher build).
async fn handle_withdraw_sats(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: Bytes,
) -> Result<HttpResponse, ActixError> {
    let did = match require_did_with_body(&req, Some(&body)).await {
        Ok(d) => d,
        Err(rsp) => return Ok(rsp),
    };
    let _transaction = crate::lock_payment_state(&*state.storage).await?;

    let req_body: WithdrawSatsBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(_) => {
            return Ok(
                HttpResponse::BadRequest().json(serde_json::json!({"error": "Invalid JSON body"}))
            );
        }
    };
    if req_body.amount == 0 {
        return Ok(HttpResponse::BadRequest()
            .json(serde_json::json!({"error": "Specify amount to withdraw"})));
    }

    // Chain selection (JSS `pay.js:779-790`).
    let chain_id = req_body
        .chain
        .clone()
        .unwrap_or_else(|| enabled_chains(&state.pay_config)[0].to_string());
    if !chain_enabled(&state.pay_config, &chain_id) {
        return Ok(HttpResponse::BadRequest().json(serde_json::json!({
            "error": format!("Chain '{chain_id}' not enabled")
        })));
    }

    // Balance check (JSS `pay.js:793-798`).
    let store = StoragePaymentStore::new(&*state.storage);
    let balance = match store.read_ledger().await {
        Ok(l) => l.get_balance(&did),
        Err(e) => return Ok(payment_error_response(e)),
    };
    if balance < req_body.amount {
        return Ok(HttpResponse::PaymentRequired().json(serde_json::json!({
            "error": "Insufficient balance", "balance": balance,
            "requested": req_body.amount
        })));
    }

    // Parse the funding voucher (the pod sat reserve to spend).
    let funding = match parse_txo_voucher(&req_body.funding) {
        Ok(v) => v,
        Err(e) => return Ok(payment_error_response(e)),
    };

    // Fetch the funding output's scriptPubKey (hex).
    let mempool = mempool_client(&state);
    if let Err(e) = recover_payment_intents(&store, &state.storage, &mempool).await {
        return Ok(payment_error_response(e));
    }
    use solid_pod_rs::mrc20::MempoolLookup;
    let funding_spk_hex = match mempool.tx(&funding.txid).await {
        Ok(tx) => match tx
            .vout
            .get(funding.vout as usize)
            .and_then(|o| o.scriptpubkey.clone())
        {
            Some(spk) => spk,
            None => {
                return Ok(HttpResponse::BadRequest()
                    .json(serde_json::json!({"error": "Funding output not found"})));
            }
        },
        Err(e) => return Ok(payment_error_response(e)),
    };

    // Build the voucher tx (fresh-key voucher output + change) — the crypto
    // lives in `bitcoin_tx::build_withdraw_voucher` (JSS `pay.js:842-869`).
    let voucher = match build_withdraw_voucher(
        &funding,
        &funding_spk_hex,
        req_body.amount,
        DEFAULT_FEE_SATS,
    ) {
        Ok(v) => v,
        Err(PaymentError::InvalidState(m)) if m.contains("funding") && m.contains("needed") => {
            return Ok(HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Not enough funding-voucher value for withdrawal + fee",
                "available": funding.amount, "needed": req_body.amount + DEFAULT_FEE_SATS
            })));
        }
        Err(e) => return Ok(payment_error_response(e)),
    };

    let expected_txid = match raw_transaction_txid(&voucher.tx.raw_hex) {
        Ok(txid) => txid,
        Err(e) => return Ok(payment_error_response(e)),
    };
    let mut payment_state = match store.read_state().await {
        Ok(s) => s,
        Err(e) => return Ok(payment_error_response(e)),
    };
    if let Err(e) = debit_payout(
        &mut payment_state.ledger,
        &did,
        req_body.amount,
        &expected_txid,
    ) {
        return Ok(payment_error_response(e));
    }
    payment_state.intents.push(PaymentIntent {
        txid: expected_txid.clone(),
        did: did.clone(),
        amount: req_body.amount,
        trail: None,
    });
    if let Err(e) = store.commit_state(&mut payment_state).await {
        return Ok(payment_error_response(e));
    }

    let txid = match mempool.broadcast_tx(&voucher.tx.raw_hex).await {
        Ok(t) => t,
        Err(e) => {
            return Ok(HttpResponse::InternalServerError().json(
                serde_json::json!({"error": format!("Broadcast outcome pending recovery: {e}")}),
            ));
        }
    };
    if txid != expected_txid {
        return Ok(HttpResponse::InternalServerError().json(serde_json::json!({
            "error": "Mempool returned a transaction id that does not match the signed transaction"
        })));
    }
    payment_state
        .intents
        .retain(|intent| intent.txid != expected_txid);
    if let Err(e) = store.commit_state(&mut payment_state).await {
        return Ok(payment_error_response(e));
    }

    // Return the new voucher URI (JSS `pay.js:890-892`).
    let voucher_uri = format!(
        "txo:{chain_id}:{txid}:0?amount={}&key={}",
        req_body.amount, voucher.voucher_privkey_hex
    );
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "voucher": voucher_uri,
        "amount": req_body.amount,
        "chain": chain_id,
        "txid": txid,
        "balance": payment_state.ledger.get_balance(&did),
    })))
}

// ---------------------------------------------------------------------------
// Route registration
// ---------------------------------------------------------------------------

/// Register all Phase-0 payment routes. Mounted unconditionally next to
/// the existing `/pay/.info` route (which is itself always-on) so the
/// gating matches exactly — there is no payments feature flag.
pub fn register(app: &mut web::ServiceConfig) {
    app.route("/pay/.balance", web::get().to(handle_balance))
        .route("/pay/.deposit", web::post().to(handle_deposit))
        .route("/pay/.address", web::get().to(handle_address))
        .route("/pay/.offers", web::get().to(handle_offers))
        .route("/pay/.sell", web::post().to(handle_sell))
        .route("/pay/.cancel", web::post().to(handle_cancel))
        .route("/pay/.swap", web::post().to(handle_swap))
        .route("/pay/.pool", web::get().to(handle_pool_get))
        .route("/pay/.pool", web::post().to(handle_pool_post))
        // Phase 4 — Bitcoin write-side (token mint/transfer + voucher).
        .route("/pay/.buy", web::post().to(handle_buy))
        .route("/pay/.withdraw", web::post().to(handle_withdraw))
        .route("/pay/.withdraw-sats", web::post().to(handle_withdraw_sats));
}

#[cfg(test)]
mod intent_recovery_tests {
    use super::*;
    use actix_web::{web, App, HttpResponse, HttpServer};
    use solid_pod_rs::storage::memory::MemoryBackend;
    use std::sync::Arc;

    const ACCOUNT: &str =
        "did:nostr:4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

    async fn fixture(status: u16) -> (MempoolHttpClient, actix_web::dev::ServerHandle) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = HttpServer::new(move || {
            App::new().route(
                "/api/tx/{txid}",
                web::get().to(move || async move {
                    HttpResponse::build(actix_web::http::StatusCode::from_u16(status).unwrap())
                        .finish()
                }),
            )
        })
        .listen(listener)
        .unwrap()
        .workers(1)
        .run();
        let handle = server.handle();
        tokio::spawn(server);
        (
            MempoolHttpClient::new(format!("http://127.0.0.1:{port}")),
            handle,
        )
    }

    async fn prepared_state() -> Arc<dyn Storage> {
        let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
        let store = StoragePaymentStore::new(&*storage);
        let mut state = store.read_state().await.unwrap();
        state
            .ledger
            .credit_by_outpoint(ACCOUNT, "satoshi", &"aa".repeat(32), 0, 100)
            .unwrap();
        state
            .ledger
            .debit_by_payout(ACCOUNT, 40, &"11".repeat(32))
            .unwrap();
        state.intents.push(PaymentIntent {
            txid: "11".repeat(32),
            did: ACCOUNT.into(),
            amount: 40,
            trail: None,
        });
        store.commit_state(&mut state).await.unwrap();
        storage
    }

    #[actix_web::test]
    async fn known_transaction_keeps_debit_and_clears_intent() {
        let storage = prepared_state().await;
        let store = StoragePaymentStore::new(&*storage);
        let (mempool, handle) = fixture(200).await;
        recover_payment_intents(&store, &storage, &mempool)
            .await
            .unwrap();
        let state = store.read_state().await.unwrap();
        assert_eq!(state.ledger.get_balance(ACCOUNT), 60);
        assert!(state.intents.is_empty());
        handle.stop(false).await;
    }

    #[actix_web::test]
    async fn definite_not_found_compensates_and_clears_intent() {
        let storage = prepared_state().await;
        let store = StoragePaymentStore::new(&*storage);
        let (mempool, handle) = fixture(404).await;
        recover_payment_intents(&store, &storage, &mempool)
            .await
            .unwrap();
        let state = store.read_state().await.unwrap();
        assert_eq!(state.ledger.get_balance(ACCOUNT), 100);
        assert!(state.intents.is_empty());
        handle.stop(false).await;
    }

    #[actix_web::test]
    async fn not_found_without_payout_receipt_retains_intent() {
        // An intent whose debit predates payout receipts: nothing to reverse,
        // so the intent stays for operator review and no balance is minted.
        let storage = prepared_state().await;
        let store = StoragePaymentStore::new(&*storage);
        let mut state = store.read_state().await.unwrap();
        state.intents[0].txid = "22".repeat(32);
        store.commit_state(&mut state).await.unwrap();
        let (mempool, handle) = fixture(404).await;
        recover_payment_intents(&store, &storage, &mempool)
            .await
            .unwrap();
        let state = store.read_state().await.unwrap();
        assert_eq!(state.ledger.get_balance(ACCOUNT), 60);
        assert_eq!(state.intents.len(), 1);
        handle.stop(false).await;
    }

    #[actix_web::test]
    async fn ledger_with_a_tampered_genesis_is_refused() {
        let storage = prepared_state().await;
        let store = StoragePaymentStore::new(&*storage);
        let mut state = store.read_state().await.unwrap();
        let genesis = solid_pod_rs::payments::LedgerGenesis::new(
            ACCOUNT,
            "Pod Credits",
            "satoshi",
            1_759_300_000,
            1,
        )
        .unwrap();
        state.ledger = WebLedger::with_genesis(genesis).unwrap();
        store.commit_state(&mut state).await.unwrap();
        assert!(store.read_state().await.is_ok());

        let (bytes, _) = storage.get(PAYMENT_STATE_PATH).await.unwrap();
        let mut raw: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        raw["ledger"]["genesis"]["name"] = "Another Ledger".into();
        storage
            .put(
                PAYMENT_STATE_PATH,
                Bytes::from(serde_json::to_vec(&raw).unwrap()),
                "application/json",
            )
            .await
            .unwrap();
        assert!(matches!(
            store.read_state().await,
            Err(PaymentError::Store(msg)) if msg.contains("genesis")
        ));
    }

    #[test]
    fn txid_of_a_witness_transaction_excludes_the_witness() {
        // version 2, segwit marker/flag, one input, one output, a one-item
        // witness, locktime 0
        let raw = format!(
            "0200000000010111{}0000000000ffffffff0110270000000000000151010 1aa00000000",
            "11".repeat(31)
        )
        .replace(' ', "");
        let want = solid_pod_rs::bitcoin_tx::decode_tx_info(&raw).unwrap().txid;
        assert_eq!(raw_transaction_txid(&raw).unwrap(), want);
    }

    fn stored_trail(states: usize) -> StoredTrail {
        let state = |seq: u64| -> Mrc20State {
            serde_json::from_value(serde_json::json!({
                "profile": "mrc20", "prev": "0".repeat(64), "seq": seq, "ops": []
            }))
            .unwrap()
        };
        StoredTrail {
            ticker: "PAY".into(),
            name: "Pay".into(),
            supply: 1,
            privkey: "11".repeat(32),
            pubkey_base: "02".to_string() + &"22".repeat(32),
            states: (0..states as u64).map(state).collect(),
            state_strings: vec![],
            current_txid: format!("{states:02x}").repeat(32),
            current_vout: 0,
            current_amount: 1,
            network: "testnet4".into(),
            date_created: String::new(),
        }
    }

    #[actix_web::test]
    async fn recovery_never_rolls_the_stored_trail_back() {
        let storage = prepared_state().await;
        let store = StoragePaymentStore::new(&*storage);
        // the intent's snapshot has 2 states; a later advance stored 3
        let mut state = store.read_state().await.unwrap();
        state.intents[0].trail = Some(stored_trail(2));
        store.commit_state(&mut state).await.unwrap();
        save_trail(&storage, &stored_trail(3)).await.unwrap();
        let (mempool, handle) = fixture(200).await;
        recover_payment_intents(&store, &storage, &mempool)
            .await
            .unwrap();
        let kept = load_trail(&storage, "PAY").await.unwrap().unwrap();
        assert_eq!(kept.states.len(), 3, "the head was rolled back");
        assert!(store.read_state().await.unwrap().intents.is_empty());
        handle.stop(false).await;
    }

    #[actix_web::test]
    async fn recovery_still_moves_a_stale_trail_forward() {
        let storage = prepared_state().await;
        let store = StoragePaymentStore::new(&*storage);
        let mut state = store.read_state().await.unwrap();
        state.intents[0].trail = Some(stored_trail(3));
        store.commit_state(&mut state).await.unwrap();
        let (raw, _) = storage.get(PAYMENT_STATE_PATH).await.unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            doc["intents"][0]["trail"]["privkey"], "",
            "payment intents must not carry issuer secrets"
        );
        save_trail(&storage, &stored_trail(2)).await.unwrap();
        let (mempool, handle) = fixture(200).await;
        recover_payment_intents(&store, &storage, &mempool)
            .await
            .unwrap();
        let kept = load_trail(&storage, "PAY").await.unwrap().unwrap();
        assert_eq!(kept.states.len(), 3);
        assert_eq!(
            kept.privkey,
            stored_trail(2).privkey,
            "recovery must retain issuer key from custody store"
        );
        handle.stop(false).await;
    }

    #[actix_web::test]
    async fn token_transfer_waits_for_the_trail_lock() {
        let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
        let state = crate::AppState::new(storage);
        let held = crate::trail_store::lock_path(&crate::trail_store::trail_path("PAY")).await;
        let waiting = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            execute_token_transfer(&state, "PAY", &"22".repeat(32), ACCOUNT, 1, 1),
        )
        .await;
        assert!(
            waiting.is_err(),
            "a transfer ran while an anchor held the trail"
        );
        drop(held);
        let done = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            execute_token_transfer(&state, "PAY", &"22".repeat(32), ACCOUNT, 1, 1),
        )
        .await
        .expect("transfer must proceed once the lock is free");
        assert!(done.is_err(), "no trail is minted, so it is refused");
    }

    #[actix_web::test]
    async fn token_transfer_behind_a_slow_anchor_answers_503_and_frees_the_payment_lock() {
        let storage: Arc<dyn Storage> = Arc::new(MemoryBackend::new());
        let state = crate::AppState::new(storage);
        let _held = crate::trail_store::lock_path(&crate::trail_store::trail_path("PAY")).await;
        let rsp = {
            // As the handlers do: the payment lock is held across the call.
            let _transaction = crate::lock_payment_state(&*state.storage).await.unwrap();
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                execute_token_transfer(&state, "PAY", &"22".repeat(32), ACCOUNT, 1, 1),
            )
            .await
            .expect("the transfer stalled behind the trail lock")
            .unwrap_err()
        };
        assert_eq!(rsp.status().as_u16(), 503);
        assert!(rsp.headers().contains_key("retry-after"));
        // The payment lock is free again for the other endpoints.
        drop(
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                crate::PAYMENT_STATE_LOCK.lock(),
            )
            .await
            .expect("the payment lock must not stay held behind the trail"),
        );
    }

    #[actix_web::test]
    async fn ambiguous_server_failure_retains_debit_and_intent() {
        let storage = prepared_state().await;
        let store = StoragePaymentStore::new(&*storage);
        let (mempool, handle) = fixture(503).await;
        recover_payment_intents(&store, &storage, &mempool)
            .await
            .unwrap();
        let state = store.read_state().await.unwrap();
        assert_eq!(state.ledger.get_balance(ACCOUNT), 60);
        assert_eq!(state.intents.len(), 1);
        handle.stop(false).await;
    }

    #[test]
    fn transfer_proof_names_the_transfers_head_coin() {
        let txid = "cd".repeat(32);
        let trail = solid_pod_rs::mrc20::Mrc20Trail {
            ticker: "TEST".into(),
            name: "Test".into(),
            supply: 1,
            pubkey_base: format!("02{}", "ab".repeat(32)),
            states: vec![],
            state_strings: vec!["{}".into()],
            current_txid: txid.clone(),
            current_vout: 0,
            current_amount: 1,
            network: "testnet4".into(),
            date_created: String::new(),
        };
        let state = Mrc20State {
            profile: solid_pod_rs::mrc20::MRC20_PROFILE.into(),
            prev: "0".repeat(64),
            seq: 0,
            ticker: None,
            name: None,
            decimals: None,
            supply: None,
            balances: None,
            ops: vec![],
            anchor: None,
        };
        let proof = transfer_proof_json(&state, &state, &trail);
        assert_eq!(proof["anchor"]["outpoint"], format!("{txid}:0"));
        assert!(parse_outpoint(proof["anchor"]["outpoint"].as_str().unwrap()).is_some());
    }
}
