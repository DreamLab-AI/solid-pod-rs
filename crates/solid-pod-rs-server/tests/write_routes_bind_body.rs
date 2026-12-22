//! AUD-010: every state-changing route binds the request body to the NIP-98
//! signature, or is listed here with the reason it does not.
//!
//! The list of routes is read from the router's own source (`build_app` and
//! the two `register` functions it calls), so a route added there without a row
//! in [`TABLE`] fails `every_registered_write_route_is_in_the_table`. Each
//! [`Policy::Signed`] row is then driven over HTTP: a request whose body was
//! replaced, one whose event has no `payload` tag, and one whose body was
//! removed are refused; the request as signed is not.
//!
//! Gated on the features that mount the optional routes; CI runs it in the
//! server's `--all-features` job.
#![cfg(all(feature = "git", feature = "forge", feature = "activitypub"))]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use actix_web::dev::{Service, ServiceResponse};
use actix_web::http::{Method, StatusCode};
use actix_web::test as http;
use bytes::Bytes;
use solid_pod_rs::auth::nip98;
use solid_pod_rs::storage::fs::FsBackend;
use solid_pod_rs::storage::Storage;
use solid_pod_rs_activitypub::{generate_actor_keypair, SsrfGuard, Store};
use solid_pod_rs_server::activitypub::{ApConfig, Federation};
use solid_pod_rs_server::remotestorage::RemoteStorage;
use solid_pod_rs_server::{build_app, AppState};

const BASE: &str = "http://localhost:8080";
const OWNER_SK: [u8; 32] = [0x17; 32];

/// How a write route treats the body of a NIP-98 request.
enum Policy {
    /// The body must match the event's `payload` tag. The row carries an
    /// example: path (`{pk}` is the owner's key), content type, signed body.
    Signed(&'static str, &'static str, &'static str),
    /// Not covered, and why.
    Not(&'static str),
}
use Policy::{Not, Signed};

const JSON: &str = "application/json";
const NO_BODY: &str = "the handler takes no body; URL and method are signed";
const STUB: &str = "answers 501 and changes nothing";
const REFUSED: &str = "refused for every caller; changes nothing";

/// `(method, path as written in the router, handler, policy)`.
#[rustfmt::skip]
const TABLE: &[(&str, &str, &str, Policy)] = &[
    // LDP.
    ("POST", r#""/{tail:.*}/""#, "handle_post", Signed("/box/", "text/plain", "a new resource")),
    ("PUT", r#""/{tail:.*}/""#, "handle_put", Not("always 405: a container cannot be PUT")),
    ("PUT", r#""/{tail:.*}""#, "handle_put", Signed("/box/put.txt", "text/plain", "intended")),
    ("PATCH", r#""/{tail:.*}""#, "handle_patch", Signed("/box/patch.ttl", "application/sparql-update", "INSERT DATA { <#a> <#b> <#c> }")),
    ("DELETE", r#""/{tail:.*}""#, "handle_delete", Not(NO_BODY)),
    ("COPY", r#""/{tail:.*}""#, "handle_copy", Not("the handler takes no body; the `Source` header is not signed (NIP-98 signs no header)")),
    // Pod creation and provisioning.
    ("POST", r#""/.pods""#, "handle_create_pod", Signed("/.pods", JSON, r#"{"name":"intended"}"#)),
    ("POST", r#""/api/accounts/new""#, "handle_create_account", Signed("/api/accounts/new", JSON, r#"{"username":"intended2"}"#)),
    ("POST", r#""/_admin/provision/{pubkey}""#, "handle_admin_provision", Not("authenticated by the X-Pod-Admin-Key secret, not NIP-98; reads no body")),
    ("POST", r#""/login/password""#, "handle_login_password", Not(STUB)),
    ("POST", r#""/account/password/reset""#, "handle_password_reset_request", Not(STUB)),
    ("POST", r#""/account/password/change""#, "handle_password_change", Not(STUB)),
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
    ("POST", r#""/{tail:.*}/git-upload-pack""#, "handle_git", Not("a read (clone, fetch); stock git cannot sign a body")),
    ("POST", r#""/{tail:.*}/git-receive-pack""#, "handle_git", Not(REFUSED)),
    ("POST", r#""/{tail:.*}/git-upload-pack""#, "git_501", Not(STUB)),
    ("POST", r#""/{tail:.*}/git-receive-pack""#, "git_501", Not(STUB)),
    ("ANY", r#""/{tail:.*}/.git""#, "<closure>", Not(REFUSED)),
    ("ANY", r#""/{tail:.*}/.git/{rest:.*}""#, "<closure>", Not(REFUSED)),
    // Forge: one handler, one resolver for every path beneath it. The forge
    // crate's own `write_routes_bind_body` test covers each of its routes.
    ("ANY", r#""/forge""#, "handle_forge", Not("the forge index, a page; changes nothing")),
    ("ANY", r#""/forge/{tail:.*}""#, "handle_forge", Signed("/forge/api/token", JSON, "{}")),
    // ActivityPub.
    ("POST", r#""/inbox""#, "activitypub::handle_inbox_post", Not("HTTP signature with a required body digest, not NIP-98")),
    ("POST", r#""/profile/card.jsonld/inbox""#, "activitypub::handle_inbox_post", Not("HTTP signature with a required body digest, not NIP-98")),
    ("POST", r#""/profile/card.jsonld/outbox""#, "activitypub::handle_outbox_post", Signed("/profile/card.jsonld/outbox", JSON, r#"{"type":"Note","content":"intended"}"#)),
    // remoteStorage.
    ("POST", r#""/remotestorage/tokens""#, "remotestorage::handle_mint", Signed("/remotestorage/tokens", JSON, r#"{"scope":"notes:rw"}"#)),
    ("DELETE", r#""/remotestorage/tokens""#, "remotestorage::handle_revoke", Not(NO_BODY)),
    ("PUT", "<resource>", "remotestorage::handle_storage", Not("a scoped bearer token, not NIP-98")),
    ("DELETE", "<resource>", "remotestorage::handle_storage", Not("a scoped bearer token, not NIP-98")),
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

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_registered_write_route_is_in_the_table() {
    let app = function(include_str!("../src/lib.rs"), "pub fn build_app(");
    let mut found = writes_in(&app);
    found.extend(writes_in(&function(
        include_str!("../src/handlers/pay.rs"),
        "fn register(",
    )));
    found.extend(writes_in(&function(
        include_str!("../src/handlers/prov.rs"),
        "fn register(",
    )));
    let listed: BTreeSet<_> = TABLE
        .iter()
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

    // Routes are registered nowhere else.
    let configured: Vec<_> = app
        .match_indices(".configure(")
        .map(|(i, m)| {
            let rest = &app[i + m.len()..];
            &rest[..rest.find(')').unwrap()]
        })
        .collect();
    assert_eq!(
        configured,
        ["handlers::pay::register", "handlers::prov::register"],
        "a new `configure` function: read its routes in this test too"
    );
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut registering: Vec<_> = files
        .iter()
        .filter(|f| {
            let text = std::fs::read_to_string(f).unwrap();
            [
                ".route(",
                "web::resource(",
                "web::scope(",
                "#[post(",
                "#[put(",
            ]
            .iter()
            .any(|p| text.contains(p))
        })
        .map(|f| f.strip_prefix(&src).unwrap().to_str().unwrap().to_string())
        .collect();
    registering.sort();
    assert_eq!(
        registering,
        ["handlers/pay.rs", "handlers/prov.rs", "lib.rs"],
        "a new file registers routes: read them in this test too"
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
    for (method, _, handler, policy) in TABLE {
        let (path, ct, body) = match policy {
            Signed(path, ct, body) => (path.replace("{pk}", &owner()), *ct, *body),
            Not(reason) => {
                assert!(!reason.is_empty(), "{handler}: say why");
                continue;
            }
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
