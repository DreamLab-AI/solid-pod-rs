//! AUD-010: every route that takes a request body binds it to the NIP-98
//! signature, or is listed here with the reason it does not.
//!
//! Three checks share [`TABLE`]:
//!
//! 1. `every_route_of_the_running_app_is_accounted_for` asks the built
//!    application. It takes every pattern from actix's own resource map,
//!    however the route was registered, and sends each one a signed request
//!    with a body for every method in [`METHODS`]. A pattern that answers a
//!    method other than GET, HEAD or OPTIONS needs a row; so does one that
//!    reads the body under any method. Whatever answers when no route matches
//!    must refuse, without reading the body. The reasons that rows give are
//!    checked where they can be (see [`Why`]).
//! 2. `every_write_route_in_the_source_is_in_the_table` reads `build_app` and
//!    the two `register` functions, for a route mounted only under a
//!    configuration or feature that the test's application does not have.
//! 3. `a_replaced_untagged_or_removed_body_is_refused_on_every_signed_route`
//!    drives each [`Policy::Signed`] row: a replaced body, a removed body and
//!    an event with no `payload` tag are refused; the request as signed is not.
//!
//! What they do not see:
//!
//! - a route that is both absent from the test's application and registered
//!   other than by `.route(path, …)` in those three functions;
//! - a GET, HEAD or OPTIONS handler, or one listed as [`Why::NoBody`], that
//!   reads its body only after a check the probe does not pass (an existing
//!   resource, another credential, a query parameter);
//! - a second handler behind a header or host guard, either inside one
//!   `web::resource` or in a second registration of a path that already
//!   answers as many methods as it has registrations;
//! - a method outside [`METHODS`] on a resource that also answers one inside it;
//! - a scope that holds only a `default_service`;
//! - a handler that imitates actix's own `405` until some condition holds;
//! - a middleware that answers a path itself;
//! - input that is not the body, such as a header.
//!
//! Gated on the features that mount the optional routes; CI runs it in the
//! server's `--all-features` job.
#![cfg(all(feature = "git", feature = "forge", feature = "activitypub"))]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use actix_web::dev::{Payload, Service, ServiceFactory, ServiceRequest, ServiceResponse};
use actix_web::http::{Method, StatusCode};
use actix_web::test as http;
use actix_web::{web, App, HttpResponse};
use bytes::Bytes;
use solid_pod_rs::auth::nip98;
use solid_pod_rs::storage::fs::FsBackend;
use solid_pod_rs::storage::Storage;
use solid_pod_rs_activitypub::{generate_actor_keypair, SsrfGuard, Store};
use solid_pod_rs_server::activitypub::{ApConfig, Federation};
use solid_pod_rs_server::nostr_mount::NostrMount;
use solid_pod_rs_server::remotestorage::RemoteStorage;
use solid_pod_rs_server::webrtc_mount::{Limits, WebRtcMount};
use solid_pod_rs_server::{build_app, AppState};

const BASE: &str = "http://localhost:8080";
const OWNER_SK: [u8; 32] = [0x17; 32];

/// How a write route treats the body of a NIP-98 request.
enum Policy {
    /// The body must match the event's `payload` tag. The row carries an
    /// example: path (`{pk}` is the owner's key), content type, signed body.
    Signed(&'static str, &'static str, &'static str),
    /// Not covered: the kind of reason, and the reason.
    Not(Why, &'static str),
}
use Policy::{Not, Signed};

/// The only reasons a route may be exempt. Each is checked against the running
/// application by `audit`, except `ReadOnly`, which a reviewer must judge.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Why {
    /// The handler takes no body. Checked: no probe's body is read.
    NoBody,
    /// Every caller is refused. Checked: every answer is an error.
    Refused,
    /// A middleware refuses it ahead of the router. Checked: the router is
    /// never reached, and every answer is an error.
    Guarded,
    /// Another credential, not NIP-98, authenticates it. Checked: the owner's
    /// NIP-98 signature alone does not succeed.
    OtherCredential,
    /// It changes nothing. Not checked.
    ReadOnly,
}
use Why::{Guarded, NoBody, OtherCredential, ReadOnly, Refused};

const JSON: &str = "application/json";
const NO_BODY: &str = "the handler takes no body; URL and method are signed";
const STUB: &str = "a stub that answers 501 and changes nothing";
const REFUSED: &str = "refused for every caller, so it changes nothing";
const BEARER: &str = "authenticated by a scoped bearer token, not by NIP-98";
const INBOX: &str = "authenticated by an HTTP signature with a required body digest";

type Row = (&'static str, &'static str, &'static str, Policy);

/// `(method, path as written in the router, handler, policy)`.
#[rustfmt::skip]
const TABLE: &[Row] = &[
    // LDP.
    ("POST", r#""/{tail:.*}/""#, "handle_post", Signed("/box/", "text/plain", "a new resource")),
    ("PUT", r#""/{tail:.*}/""#, "handle_put", Not(Refused, "always 405, because a container cannot be PUT")),
    ("PUT", r#""/{tail:.*}""#, "handle_put", Signed("/box/put.txt", "text/plain", "intended")),
    ("PATCH", r#""/{tail:.*}""#, "handle_patch", Signed("/box/patch.ttl", "application/sparql-update", "INSERT DATA { <#a> <#b> <#c> }")),
    ("DELETE", r#""/{tail:.*}""#, "handle_delete", Not(NoBody, NO_BODY)),
    ("COPY", r#""/{tail:.*}""#, "handle_copy", Not(NoBody, "the handler takes no body; a signed COPY names its source in the signed URL (`copy_source_is_signed`)")),
    // Pod creation and provisioning.
    ("POST", r#""/.pods""#, "handle_create_pod", Signed("/.pods", JSON, r#"{"name":"intended"}"#)),
    ("POST", r#""/api/accounts/new""#, "handle_create_account", Signed("/api/accounts/new", JSON, r#"{"username":"intended2"}"#)),
    ("POST", r#""/_admin/provision/{pubkey}""#, "handle_admin_provision", Not(OtherCredential, "authenticated by the X-Pod-Admin-Key secret, not NIP-98; reads no body")),
    ("POST", r#""/login/password""#, "handle_login_password", Not(Refused, STUB)),
    ("POST", r#""/account/password/reset""#, "handle_password_reset_request", Not(Refused, STUB)),
    ("POST", r#""/account/password/change""#, "handle_password_change", Not(Refused, STUB)),
    // Payments.
    ("POST", r#""/pay/.deposit""#, "handle_deposit", Signed("/pay/.deposit", JSON, "{}")),
    ("POST", r#""/pay/.sell""#, "handle_sell", Signed("/pay/.sell", JSON, "{}")),
    ("POST", r#""/pay/.cancel""#, "handle_cancel", Signed("/pay/.cancel", JSON, "{}")),
    ("POST", r#""/pay/.swap""#, "handle_swap", Signed("/pay/.swap", JSON, "{}")),
    ("POST", r#""/pay/.pool""#, "handle_pool_post", Signed("/pay/.pool", JSON, "{}")),
    ("POST", r#""/pay/.buy""#, "handle_buy", Signed("/pay/.buy", JSON, "{}")),
    ("POST", r#""/pay/.withdraw""#, "handle_withdraw", Signed("/pay/.withdraw", JSON, "{}")),
    ("POST", r#""/pay/.withdraw-sats""#, "handle_withdraw_sats", Signed("/pay/.withdraw-sats", JSON, "{}")),
    // MCP: an unverified caller is anonymous, and WAC refuses the tool call.
    ("POST", r#""/mcp""#, "mcp::handle_mcp", Signed("/mcp", JSON, r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_resource","arguments":{"path":"/box/mcp.txt","content":"intended","contentType":"text/plain"}}}"#)),
    // Provenance.
    ("POST", r#""/{pod}/_prov/anchor""#, "handle_anchor", Signed("/{pk}/_prov/anchor", JSON, "{}")),
    // Git control panel.
    ("POST", r#""/pods/{pubkey}/_git/stage""#, "handle_git_stage", Signed("/pods/{pk}/_git/stage", JSON, r#"{"paths":["a.txt"]}"#)),
    ("POST", r#""/pods/{pubkey}/_git/unstage""#, "handle_git_unstage", Signed("/pods/{pk}/_git/unstage", JSON, r#"{"paths":["a.txt"]}"#)),
    ("POST", r#""/pods/{pubkey}/_git/commit""#, "handle_git_commit", Signed("/pods/{pk}/_git/commit", JSON, r#"{"message":"intended"}"#)),
    ("POST", r#""/pods/{pubkey}/_git/branch""#, "handle_git_create_branch", Signed("/pods/{pk}/_git/branch", JSON, r#"{"name":"intended"}"#)),
    ("POST", r#""/pods/{pubkey}/_git/discard""#, "handle_git_discard", Signed("/pods/{pk}/_git/discard", JSON, r#"{"paths":["a.txt"]}"#)),
    // Git smart HTTP.
    ("GET", r#""/{tail:.*}/info/refs""#, "handle_git", Not(ReadOnly, "ref discovery for a clone or fetch; shares a handler that takes a body")),
    ("POST", r#""/{tail:.*}/git-upload-pack""#, "handle_git", Not(ReadOnly, "a read (clone, fetch); stock git cannot sign a body")),
    ("POST", r#""/{tail:.*}/git-receive-pack""#, "handle_git", Not(Refused, REFUSED)),
    ("POST", r#""/{tail:.*}/git-upload-pack""#, "git_501", Not(Refused, STUB)),
    ("POST", r#""/{tail:.*}/git-receive-pack""#, "git_501", Not(Refused, STUB)),
    ("ANY", r#""/{tail:.*}/.git""#, "<closure>", Not(Guarded, "the dotfile guard refuses every `.git` path before the router")),
    ("ANY", r#""/{tail:.*}/.git/{rest:.*}""#, "<closure>", Not(Guarded, "the dotfile guard refuses every `.git` path before the router")),
    // Forge: one handler, one resolver for every path beneath it. The forge
    // crate's own `write_routes_bind_body` test covers each of its routes.
    ("ANY", r#""/forge""#, "handle_forge", Not(ReadOnly, "the forge index, a page; changes nothing")),
    ("ANY", r#""/forge/{tail:.*}""#, "handle_forge", Signed("/forge/api/token", JSON, "{}")),
    // ActivityPub.
    ("POST", r#""/inbox""#, "activitypub::handle_inbox_post", Not(OtherCredential, INBOX)),
    ("POST", r#""/profile/card.jsonld/inbox""#, "activitypub::handle_inbox_post", Not(OtherCredential, INBOX)),
    ("POST", r#""/profile/card.jsonld/outbox""#, "activitypub::handle_outbox_post", Signed("/profile/card.jsonld/outbox", JSON, r#"{"type":"Note","content":"intended"}"#)),
    // remoteStorage.
    ("POST", r#""/remotestorage/tokens""#, "remotestorage::handle_mint", Signed("/remotestorage/tokens", JSON, r#"{"scope":"notes:rw"}"#)),
    ("DELETE", r#""/remotestorage/tokens""#, "remotestorage::handle_revoke", Not(NoBody, NO_BODY)),
    ("PUT", "<resource>", "remotestorage::handle_storage", Not(OtherCredential, BEARER)),
    ("DELETE", "<resource>", "remotestorage::handle_storage", Not(OtherCredential, BEARER)),
];

// ---------------------------------------------------------------------------
// The routes, read from the router
// ---------------------------------------------------------------------------

/// The body of the function that `signature` starts, without line comments.
fn function(source: &str, signature: &str) -> String {
    let at = source.find(signature).expect("the function exists");
    let end = source[at..].find("\n}\n").expect("the function ends") + at;
    source[at..end]
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every `(method, path, handler)` registered in `body`, reads left out.
fn writes_in(body: &str) -> BTreeSet<(String, String, String)> {
    const GUARDS: [&str; 8] = [
        "web::get(",
        "web::head(",
        "web::post(",
        "web::put(",
        "web::patch(",
        "web::delete(",
        "web::method(",
        "web::route(",
    ];
    let mut out = BTreeSet::new();
    let mut from = 0;
    while let Some(i) = body[from..].find(".to(") {
        let to = from + i;
        let (guard_at, guard) = GUARDS
            .iter()
            .filter_map(|g| body[from..to].rfind(g).map(|p| (from + p, *g)))
            .max()
            .unwrap_or_else(|| panic!("no method guard before: {}", &body[to..to + 60]));
        let method = match guard {
            "web::method(" if body[guard_at..to].contains("OPTIONS") => "OPTIONS".into(),
            "web::method(" if body[guard_at..to].contains(r#"b"COPY""#) => "COPY".into(),
            "web::method(" => format!("unknown method: {}", &body[guard_at..to]),
            "web::route(" => "ANY".into(),
            g => g[5..g.len() - 1].to_uppercase(),
        };
        let route = body[from..guard_at]
            .rfind(".route(")
            .map(|p| from + p + ".route(".len())
            .expect("a `.route(` before its guard");
        let path = body[route..guard_at].trim().trim_end_matches(',').trim();
        let path = if path.is_empty() { "<resource>" } else { path };
        let rest = &body[to + ".to(".len()..];
        let handler = if rest.starts_with("||") {
            "<closure>"
        } else {
            rest[..rest.find(')').unwrap()].trim()
        };
        if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
            out.insert((method, path.to_string(), handler.to_string()));
        }
        from = to + ".to(".len();
    }
    out
}

/// The remoteStorage resource's pattern is built at run time, so the source
/// reader reports `<resource>` for it.
const STORAGE: &str = "/storage/me{tail:(/.*)?}";

/// A row's path as the running application's resource map spells it.
fn pattern(row: &Row) -> &'static str {
    match row.1 {
        "<resource>" => STORAGE,
        path => path.trim_matches('"'),
    }
}

fn is_read(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS")
}

#[test]
fn every_write_route_in_the_source_is_in_the_table() {
    let mut found = BTreeSet::new();
    for (source, signature) in [
        (include_str!("../src/lib.rs"), "pub fn build_app("),
        (include_str!("../src/handlers/pay.rs"), "fn register("),
        (include_str!("../src/handlers/prov.rs"), "fn register("),
    ] {
        found.extend(writes_in(&function(source, signature)));
    }
    let listed: BTreeSet<_> = TABLE
        .iter()
        .filter(|row| !is_read(row.0))
        .map(|(m, p, h, _)| (m.to_string(), p.to_string(), h.to_string()))
        .collect();
    let missing: Vec<_> = found.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&found).collect();
    assert!(
        missing.is_empty(),
        "write routes with no row in TABLE; bind the body to the NIP-98 event \
         (`extract_pubkey_with_body`) and add a row: {missing:#?}"
    );
    assert!(
        stale.is_empty(),
        "rows for routes not registered: {stale:#?}"
    );
}

/// The reader itself: a route added in any of the router's spellings is seen.
#[test]
fn the_route_reader_sees_a_new_write_route() {
    let seen = writes_in(
        r#"app.route("/a", web::get().to(read))
            .route(
                "/b",
                web::post().to(handlers::write),
            )
            .route("/c", web::method(actix_web::http::Method::OPTIONS).to(pre))
            .service(web::resource(p).route(web::put().to(store)))
            .route("/d", web::route().to(|| async { 1 }))"#,
    );
    let row = |m: &str, p: &str, h: &str| (m.to_string(), p.to_string(), h.to_string());
    assert_eq!(
        seen,
        BTreeSet::from([
            row("POST", r#""/b""#, "handlers::write"),
            row("PUT", "<resource>", "store"),
            row("ANY", r#""/d""#, "<closure>"),
        ])
    );
}

// ---------------------------------------------------------------------------
// The routes, asked of the running application
// ---------------------------------------------------------------------------

/// Every method a probe sends. The last is no real method: only a route that
/// takes any method, or a default service, can answer it.
const METHODS: &[&str] = &[
    "GET",
    "HEAD",
    "OPTIONS",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "COPY",
    "MOVE",
    "LINK",
    "UNLINK",
    "MKCOL",
    "LOCK",
    "UNLOCK",
    "PROPFIND",
    "PROPPATCH",
    "REPORT",
    "SEARCH",
    "QUERY",
    "CONNECT",
    "TRACE",
    "ANYMETHOD",
];

/// The body types an extractor might insist on before it reads.
const TYPES: [&str; 4] = [
    JSON,
    "application/x-www-form-urlencoded",
    "text/plain",
    "application/octet-stream",
];

/// Every full route pattern in a resource map, from its `{:#?}` text: actix
/// offers no iterator over it. A nested node is indented further than its
/// scope, and `named` repeats nodes that `nodes` also holds. A format this does
/// not recognise fails the test.
fn patterns_in(tree: &str) -> Vec<String> {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let mut out = Vec::new();
    let mut scopes: Vec<(usize, String)> = Vec::new();
    let mut lines = tree.lines();
    while let Some(line) = lines.next() {
        match line.trim() {
            "named: {" => {
                let end = format!("{}}},", " ".repeat(indent(line)));
                assert!(lines.any(|l| l == end), "`named` ends");
            }
            // A scope's own pattern, the last one seen, is not a route.
            "nodes: Some(" => {
                out.pop().expect("a scope has a pattern");
            }
            text if text.starts_with("patterns: ") => {
                assert_eq!(text, "patterns: Single(", "a route with several patterns");
                let literal = lines.next().unwrap().trim().trim_end_matches(',');
                let own: String = serde_json::from_str(literal).expect("a string literal");
                while scopes.last().is_some_and(|(at, _)| *at >= indent(line)) {
                    scopes.pop();
                }
                let prefix = scopes.last().map_or("", |(_, p)| p.as_str());
                let full = format!("{prefix}{own}");
                scopes.push((indent(line), full.clone()));
                out.push(full);
            }
            _ => {}
        }
    }
    out
}

/// A path the pattern matches: each `{name}` or `{name:regex}` filled in.
fn sample(pattern: &str) -> String {
    let mut out = String::new();
    let mut rest = pattern;
    while let Some(open) = rest.find('{') {
        let close = open + rest[open..].find('}').expect("a closed segment");
        out.push_str(&rest[..open]);
        out.push_str(&match &rest[open + 1..close] {
            "pubkey" | "pk" | "pod" => owner(),
            "tail:(/.*)?" => "/x.txt".to_string(),
            _ => "x".to_string(),
        });
        rest = &rest[close + 1..];
    }
    out + rest
}

/// A request body that notes whether anything read it.
struct Watched {
    data: Option<Bytes>,
    read: Rc<Cell<bool>>,
}

impl futures_util::Stream for Watched {
    type Item = Result<Bytes, actix_http::error::PayloadError>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.read.set(true);
        std::task::Poll::Ready(self.data.take().map(Ok))
    }
}

/// What one probe met.
struct Seen {
    /// Whether the router chose a route or scope. If not, a middleware or the
    /// application's default service answered.
    routed: bool,
    /// The pattern of the route that answered, if `routed`.
    pattern: Option<String>,
    status: StatusCode,
    body_read: bool,
}

/// Sends every `(method, path, content type)` that `probes` makes of the
/// application's patterns, each with a distinct body and signed by the owner.
async fn ask<T, B>(
    app: App<T>,
    probes: impl Fn(&[String]) -> Vec<(&'static str, String, &'static str)>,
) -> (Vec<String>, Vec<Seen>)
where
    T: ServiceFactory<
            ServiceRequest,
            Config = (),
            Response = ServiceResponse<B>,
            Error = actix_web::Error,
            InitError = (),
        > + 'static,
    B: actix_web::body::MessageBody + 'static,
{
    type Met = (bool, Option<String>, Option<String>);
    static SERIAL: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let read = Rc::new(Cell::new(false));
    let met: Rc<RefCell<Met>> = Rc::default();
    let want_map = Rc::new(Cell::new(true));
    let app = http::init_service(app.wrap_fn({
        let (read, met, want_map) = (read.clone(), met.clone(), want_map.clone());
        move |mut req, next| {
            let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let body = format!("{{\"probe\":{serial}}}");
            let method = req.method().to_string();
            let auth = sign(&method, req.uri().path(), Some(body.as_bytes()));
            req.headers_mut().insert(
                actix_web::http::header::AUTHORIZATION,
                auth.parse().unwrap(),
            );
            let stream = Watched {
                data: Some(body.into()),
                read: read.clone(),
            };
            req.set_payload(Payload::Stream {
                payload: Box::pin(stream),
            });
            let (met, want_map) = (met.clone(), want_map.clone());
            let answer = next.call(req);
            async move {
                let answer = answer.await?;
                let req = answer.request();
                let map = want_map
                    .replace(false)
                    .then(|| format!("{:#?}", req.resource_map()));
                // The router consumes the path it matches.
                let routed = req.match_info().unprocessed() != req.path();
                *met.borrow_mut() = (routed, req.match_pattern(), map);
                Ok(answer)
            }
        }
    }))
    .await;

    http::try_call_service(&app, http::TestRequest::default().to_request())
        .await
        .map(|_| ())
        .expect("the first request is answered");
    let tree = met.borrow_mut().2.take().expect("the resource map");
    let patterns = patterns_in(&tree);
    assert!(!patterns.is_empty(), "no pattern found in: {tree}");

    let mut seen = Vec::new();
    for (method, path, ct) in probes(&patterns) {
        read.set(false);
        *met.borrow_mut() = Default::default();
        let req = http::TestRequest::default()
            .method(Method::from_bytes(method.as_bytes()).unwrap())
            .uri(&path)
            .insert_header(("content-type", ct))
            .to_request();
        let status = match http::try_call_service(&app, req).await {
            Ok(rsp) => rsp.status(),
            Err(e) => e.as_response_error().status_code(),
        };
        let (routed, pattern, _) = met.take();
        seen.push(Seen {
            routed,
            pattern,
            status,
            body_read: read.get(),
        });
    }
    (patterns, seen)
}

/// What is wrong with the routes of the application that `make` builds, given
/// `table`.
async fn audit<T, B>(make: impl Fn() -> App<T>, table: &[Row]) -> Vec<String>
where
    T: ServiceFactory<
            ServiceRequest,
            Config = (),
            Response = ServiceResponse<B>,
            Error = actix_web::Error,
            InitError = (),
        > + 'static,
    B: actix_web::body::MessageBody + 'static,
{
    // A read is sent with every content type, for the body it might read.
    let probes = |patterns: &[String]| {
        let mut out = Vec::new();
        for p in patterns.iter().collect::<BTreeSet<_>>() {
            for m in METHODS {
                let types = if is_read(m) { &TYPES[..] } else { &TYPES[..1] };
                out.extend(types.iter().map(|ct| (*m, sample(p), *ct)));
            }
        }
        out
    };
    let (patterns, seen) = ask(make(), probes).await;
    let distinct: BTreeSet<_> = patterns.iter().collect();
    let targets: BTreeMap<_, _> = distinct.iter().map(|p| (sample(p), p.as_str())).collect();
    assert_eq!(
        targets.len(),
        distinct.len(),
        "each pattern has its own sample"
    );

    let mut wrong = BTreeSet::new();
    // For each pattern, the methods that some route of that pattern answers.
    let mut answered: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut used = BTreeSet::new();
    // Answers given where no route matches, each with one example.
    let mut strays = BTreeMap::new();
    for ((method, path, _), seen) in probes(&patterns).into_iter().zip(&seen) {
        let target = targets[&path];
        let own = seen.pattern.as_deref().filter(|_| seen.routed);
        let Some(own) = own else {
            let row = table.iter().position(|r| {
                matches!(r.3, Not(Guarded, _)) && pattern(r) == target && r.0 == "ANY"
            });
            if let Some(row) = row {
                used.insert(row);
                answered.entry(target).or_default().insert(method);
            }
            // No route: only a refusal that ignores the body will do.
            if !seen.status.is_client_error() || seen.body_read {
                strays
                    .entry(seen.status)
                    .or_insert(format!("{method} {path}"));
            }
            continue;
        };
        if own != target {
            continue; // Another route's; that route has its own probes.
        }
        let row = table
            .iter()
            .position(|r| pattern(r) == target && (r.0 == method || r.0 == "ANY"));
        // actix's own answer for a method that a resource has no route for.
        if row.is_none() && seen.status == StatusCode::METHOD_NOT_ALLOWED && !seen.body_read {
            continue;
        }
        answered.entry(target).or_default().insert(method);
        let Some(row) = row else {
            if !is_read(method) {
                wrong.insert(format!(
                    "{method} {target}: a write route with no row in TABLE"
                ));
            } else if seen.body_read {
                wrong.insert(format!(
                    "{method} {target}: reads the body; no row in TABLE"
                ));
            }
            continue;
        };
        used.insert(row);
        let Not(why, _) = table[row].3 else { continue };
        let holds = match why {
            NoBody => !seen.body_read,
            Refused => seen.status.is_client_error() || seen.status.is_server_error(),
            OtherCredential => !seen.status.is_success(),
            Guarded => false,
            ReadOnly => true,
        };
        if !holds {
            wrong.insert(format!(
                "{method} {target}: listed as {why:?}, but answered {} (body read: {})",
                seen.status, seen.body_read
            ));
        }
    }
    for (status, example) in strays {
        wrong.insert(format!(
            "no route matches, yet a default service answers {status} (as to {example})"
        ));
    }
    // Each registration of a pattern must have answered something, or a route
    // sits behind a guard, a method or an earlier route the probes do not pass.
    for target in distinct {
        let registered = patterns.iter().filter(|p| *p == target).count();
        let reached = answered.get(target.as_str()).map_or(0, BTreeSet::len);
        if reached < registered {
            wrong.insert(format!(
                "{target}: registered {registered} times, but only {reached} methods answered"
            ));
        }
    }
    for (i, row) in table.iter().enumerate() {
        let twin = used
            .iter()
            .any(|u: &usize| pattern(&table[*u]) == pattern(row) && table[*u].0 == row.0);
        if !used.contains(&i) && !twin {
            wrong.insert(format!("{} {}: a row for no route", row.0, pattern(row)));
        }
        if let Not(_, text) = &row.3 {
            if !explains(text) {
                wrong.insert(format!("{} {}: {text:?} is no reason", row.0, pattern(row)));
            }
        }
    }
    wrong.into_iter().collect()
}

/// A reason says something: at least five different words of two letters.
fn explains(text: &str) -> bool {
    let words: BTreeSet<_> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() > 1 && w.chars().any(char::is_alphabetic))
        .map(str::to_lowercase)
        .collect();
    words.len() >= 5
}

#[actix_web::test]
async fn every_route_of_the_running_app_is_accounted_for() {
    let dir = tempfile::tempdir().unwrap();
    let state = pod(dir.path()).await;
    let wrong = audit(|| build_app(state.clone()), TABLE).await;
    assert!(
        wrong.is_empty(),
        "bind the body to the NIP-98 event (`extract_pubkey_with_body`) and add \
         a row to TABLE:\n{}",
        wrong.join("\n")
    );
}

/// The ways of adding a route that a reading of `build_app` missed, and the
/// exemptions that explain nothing, are each caught.
#[actix_web::test]
async fn the_audit_catches_every_way_of_adding_a_route() {
    async fn takes_body(_: Bytes) -> HttpResponse {
        HttpResponse::Ok().finish()
    }
    #[actix_web::post("/new")]
    async fn by_post() -> HttpResponse {
        HttpResponse::Ok().finish()
    }
    #[actix_web::patch("/new")]
    async fn by_patch() -> HttpResponse {
        HttpResponse::Ok().finish()
    }
    #[actix_web::delete("/new")]
    async fn by_delete() -> HttpResponse {
        HttpResponse::Ok().finish()
    }
    fn helper() -> actix_web::Resource {
        web::resource("/new").route(web::put().to(takes_body))
    }
    fn nested(cfg: &mut web::ServiceConfig) {
        cfg.service(web::scope("/in").service(helper()));
    }
    macro_rules! caught {
        ($what:literal, $table:expr, $expect:literal, |$app:ident| $more:expr) => {{
            let make = || {
                let $app = App::new().route("/read", web::get().to(HttpResponse::Ok));
                $more
            };
            let wrong = audit(make, $table).await;
            assert!(
                wrong.iter().any(|w| w.contains($expect)),
                "{}: {wrong:#?}",
                $what
            );
        }};
    }
    let base = || App::new().route("/read", web::get().to(HttpResponse::Ok));
    let clean = audit(base, &[]).await;
    assert!(clean.is_empty(), "{clean:#?}");

    caught!("GET with a body", &[], "GET /new: reads the body", |app| {
        app.route("/new", web::get().to(takes_body))
    });
    caught!("#[post]", &[], "POST /new: a write", |app| app
        .service(by_post));
    caught!("#[patch]", &[], "PATCH /new: a write", |app| app
        .service(by_patch));
    caught!("#[delete]", &[], "DELETE /new: a write", |app| app
        .service(by_delete));
    caught!("a helper's resource", &[], "PUT /new: a write", |app| app
        .service(helper()));
    caught!(
        "a scope in a configure helper",
        &[],
        "PUT /in/new: a write",
        |app| app.configure(nested)
    );
    caught!("default_service", &[], "a default service answers", |app| {
        app.default_service(web::to(takes_body))
    });
    caught!("a guarded route", &[], "/new: registered 1 times", |app| {
        app.route(
            "/new",
            web::post()
                .guard(actix_web::guard::Header("x-new", "1"))
                .to(takes_body),
        )
    });
    caught!(
        "a method no probe sends",
        &[],
        "/new: registered 1 times",
        |app| app.route(
            "/new",
            web::method(Method::from_bytes(b"NEW").unwrap()).to(takes_body)
        )
    );

    const PATH: &str = r#""/new""#;
    let row = |why, text| [("PUT", PATH, "takes_body", Not(why, text))];
    let text = "a long enough reason with several words";
    caught!(
        "NoBody, but it reads",
        &row(NoBody, text),
        "listed as NoBody",
        |app| app.service(helper())
    );
    caught!(
        "Refused, but it answers",
        &row(Refused, text),
        "listed as Refused",
        |app| app.service(helper())
    );
    caught!(
        "Guarded, but it is reached",
        &row(Guarded, text),
        "listed as Guarded",
        |app| app.service(helper())
    );
    caught!(
        "NIP-98 succeeds",
        &row(OtherCredential, text),
        "listed as OtherC",
        |app| app.service(helper())
    );
    caught!(
        "an empty reason",
        &row(ReadOnly, "n/a - - ok ok ok"),
        "is no reason",
        |app| app.service(helper())
    );
    caught!(
        "a stale row",
        &row(ReadOnly, text),
        "a row for no route",
        |app| app
    );
}

// ---------------------------------------------------------------------------
// The behaviour
// ---------------------------------------------------------------------------

fn owner() -> String {
    let key = k256::schnorr::SigningKey::from_slice(&OWNER_SK).unwrap();
    hex::encode(key.verifying_key().to_bytes())
}

/// Two events with the same method, path and body in one second are one event,
/// which the process-wide replay guard admits once: tests use distinct bodies.
fn sign(method: &str, path: &str, body: Option<&[u8]>) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let url = format!("{BASE}{path}");
    let token = nip98::mint_with_payload(&url, method, body, &hex::encode(OWNER_SK), now).unwrap();
    format!("Nostr {token}")
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .args(["-c", "user.name=T", "-c", "user.email=t@e.st"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("git runs");
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// A pod whose root the owner controls, with every optional mount on and a
/// repository holding uncommitted work in `a.txt` and `b.txt`.
async fn pod(dir: &Path) -> AppState {
    let storage = Arc::new(FsBackend::new(dir).await.unwrap());
    let acl = format!(
        "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
         <#o> a acl:Authorization ; acl:agent <did:nostr:{}> ; acl:accessTo </> ; \
         acl:default </> ; acl:mode acl:Read, acl:Write, acl:Control .\n",
        owner()
    );
    storage
        .put("/.acl", Bytes::from(acl), "text/turtle")
        .await
        .unwrap();
    storage.create_container("/box/").await.unwrap();
    storage
        .put(
            "/box/patch.ttl",
            Bytes::from_static(b"<#x> <#y> <#z> ."),
            "text/turtle",
        )
        .await
        .unwrap();

    let repo = dir.join(owner());
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.name", "T"]);
    git(&repo, &["config", "user.email", "t@e.st"]);
    for f in ["a.txt", "b.txt"] {
        std::fs::write(repo.join(f), "committed\n").unwrap();
    }
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "first"]);
    for f in ["a.txt", "b.txt"] {
        std::fs::write(repo.join(f), "unsaved work\n").unwrap();
    }

    let mut state = AppState::new(storage);
    state.data_root = Some(dir.to_path_buf());
    state.public_base_url = Some(BASE.into());
    state.nodeinfo.base_url = BASE.into();
    state.nodeinfo.open_registrations = true;
    state.mcp_enabled = true;
    state.remotestorage = Some(RemoteStorage::new("me", Some(dir)).unwrap());
    state.nostr = Some(NostrMount::new("/relay", 100).unwrap());
    state.webrtc = Some(WebRtcMount::with_limits("/webrtc", Limits::default()).unwrap());
    let (private_pem, public_pem) = generate_actor_keypair().unwrap();
    let cfg = ApConfig::from_knobs(Some("me"), Some("me"), None, None, public_pem).unwrap();
    let store = Store::connect("sqlite::memory:").await.unwrap();
    let fed = Federation::start(
        &cfg,
        private_pem,
        BASE,
        store,
        SsrfGuard::default(),
        Duration::from_secs(3600),
    )
    .unwrap();
    state.activitypub = Some(Arc::new(cfg));
    state.set_ap_federation(fed);
    state
}

async fn send<S, B>(app: &S, method: &str, path: &str, ct: &str, auth: &str, body: &str) -> Answer
where
    S: Service<actix_http::Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: actix_web::body::MessageBody,
{
    let req = http::TestRequest::default()
        .method(Method::from_bytes(method.as_bytes()).unwrap())
        .uri(path)
        .insert_header(("content-type", ct))
        .insert_header(("authorization", auth))
        .set_payload(body.to_string())
        .to_request();
    match http::try_call_service(app, req).await {
        Ok(rsp) => Answer {
            status: rsp.status(),
            text: String::from_utf8_lossy(&http::read_body(rsp).await).into_owned(),
        },
        Err(e) => Answer {
            status: e.as_response_error().status_code(),
            text: e.to_string(),
        },
    }
}

#[derive(Debug)]
struct Answer {
    status: StatusCode,
    text: String,
}

impl Answer {
    /// Refused as unauthenticated. MCP reports a refused tool call inside a
    /// 200 JSON-RPC answer.
    fn refused(&self) -> bool {
        matches!(self.status.as_u16(), 401 | 403) || self.text.contains("access denied")
    }
}

#[actix_web::test]
async fn a_replaced_untagged_or_removed_body_is_refused_on_every_signed_route() {
    let dir = tempfile::tempdir().unwrap();
    let app = http::init_service(build_app(pod(dir.path()).await)).await;
    let mut wrong = Vec::new();
    for (method, _, _, policy) in TABLE {
        let (path, ct, body) = match policy {
            Signed(path, ct, body) => (path.replace("{pk}", &owner()), *ct, *body),
            Not(..) => continue,
        };
        let method = if *method == "ANY" { "POST" } else { method };
        let auth = sign(method, &path, Some(body.as_bytes()));
        let untagged = sign(method, &path, None);
        // Still the kind of body the route takes: only its bytes differ.
        let replaced = format!("{body} ");
        for (what, auth, sent) in [
            ("body replaced", &auth, replaced.as_str()),
            ("body removed", &auth, ""),
            ("no payload tag", &untagged, body),
        ] {
            let answer = send(&app, method, &path, ct, auth, sent).await;
            // Some handlers answer 400 to an empty body before they read the
            // credential, which accepts nothing either.
            let refused =
                answer.refused() || (sent.is_empty() && answer.status == StatusCode::BAD_REQUEST);
            if !refused {
                wrong.push(format!("{method} {path} accepted, {what}: {answer:?}"));
            }
        }
        // The token is still good for the body it was signed for: the refusals
        // above are about the body, and they did not spend it.
        let answer = send(&app, method, &path, ct, &auth, body).await;
        if answer.refused() {
            wrong.push(format!("{method} {path} refused, as signed: {answer:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What the missing check allowed: whoever held a signed panel request before
/// it was delivered could choose what it did.
#[actix_web::test]
async fn a_substituted_panel_body_changes_nothing_in_the_repository() {
    let dir = tempfile::tempdir().unwrap();
    let app = http::init_service(build_app(pod(dir.path()).await)).await;
    let repo = dir.path().join(owner());
    let base = format!("/pods/{}/_git", owner());

    // Signed: discard a.txt. Sent: discard everything.
    let path = format!("{base}/discard");
    let auth = sign("POST", &path, Some(br#"{"paths":["a.txt"],"all":false}"#));
    let answer = send(&app, "POST", &path, JSON, &auth, r#"{"paths":["."]}"#).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{answer:?}");
    for f in ["a.txt", "b.txt"] {
        let text = std::fs::read_to_string(repo.join(f)).unwrap();
        assert_eq!(text, "unsaved work\n", "{f} was discarded");
    }

    // Signed: one commit message. Sent: another message and author.
    git(&repo, &["add", "a.txt"]);
    let path = format!("{base}/commit");
    let auth = sign("POST", &path, Some(br#"{"message":"the owner's"}"#));
    let forged = r#"{"message":"forged","author_name":"Someone","author_email":"s@e.st"}"#;
    let answer = send(&app, "POST", &path, JSON, &auth, forged).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{answer:?}");
    assert_eq!(git(&repo, &["log", "--format=%s"]), "first");

    // The owner's own request, delivered as signed, still works once.
    let answer = send(
        &app,
        "POST",
        &path,
        JSON,
        &auth,
        r#"{"message":"the owner's"}"#,
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
    assert_eq!(git(&repo, &["log", "-1", "--format=%s"]), "the owner's");
}
