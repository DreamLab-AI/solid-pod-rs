//! A signed `COPY` copies the resource its signer named, and no other.
//!
//! NIP-98 signs the method and URL, not the headers. When the source came from
//! the `Source` header alone, whoever held the request before the server did
//! could name another resource the signer may read, and have it written to the
//! signed destination, which may be public.

use std::sync::Arc;

use actix_web::http::Method;
use actix_web::test as http;
use bytes::Bytes;
use solid_pod_rs::auth::nip98;
use solid_pod_rs::storage::memory::MemoryBackend;
use solid_pod_rs::storage::Storage;
use solid_pod_rs_server::{build_app, AppState};

const SK: [u8; 32] = [0x23; 32];
const HOST: &str = "pod.example";

fn owner() -> String {
    let key = k256::schnorr::SigningKey::from_slice(&SK).unwrap();
    format!("did:nostr:{}", hex::encode(key.verifying_key().to_bytes()))
}

/// The owner controls everything; anyone may read and write `/public/`.
async fn pod() -> Arc<MemoryBackend> {
    let s = Arc::new(MemoryBackend::new());
    let owner = owner();
    let rule = |target: &str| {
        format!(
            "@prefix acl: <http://www.w3.org/ns/auth/acl#> .\n\
             <#o> a acl:Authorization ; acl:agent <{owner}> ; acl:accessTo <{target}> ; \
             acl:default <{target}> ; acl:mode acl:Read, acl:Write, acl:Control .\n"
        )
    };
    let public = format!(
        "{}<#p> a acl:Authorization ; \
         acl:agentClass <http://xmlns.com/foaf/0.1/Agent> ; acl:accessTo </public/> ; \
         acl:default </public/> ; acl:mode acl:Read, acl:Write .\n",
        rule("/public/")
    );
    for (path, body, ct) in [
        ("/.acl", rule("/"), "text/turtle"),
        ("/public.acl", public, "text/turtle"),
        ("/private/diary.txt", "secret".into(), "text/plain"),
        ("/private/a b+c.txt", "spaced".into(), "text/plain"),
        ("/notes/flyer.txt", "flyer".into(), "text/plain"),
        ("/public/open.txt", "open".into(), "text/plain"),
    ] {
        s.put(path, Bytes::from(body), ct).await.unwrap();
    }
    s
}

/// Sends `COPY {uri}`, signed for `signed` if given, and returns the status
/// and what the pod then holds at `/public/out.txt`.
async fn copy(signed: Option<&str>, uri: &str, source: Option<&str>) -> (u16, Option<String>) {
    let s = pod().await;
    let app = http::init_service(build_app(AppState::new(s.clone()))).await;
    let mut req = http::TestRequest::default()
        .method(Method::from_bytes(b"COPY").unwrap())
        .uri(uri)
        .insert_header(("host", HOST));
    if let Some(signed) = signed {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let url = format!("http://{HOST}{signed}");
        let token = nip98::mint(&url, "COPY", &hex::encode(SK), now).unwrap();
        req = req.insert_header(("authorization", format!("Nostr {token}")));
    }
    if let Some(source) = source {
        req = req.insert_header(("source", source));
    }
    let status = http::call_service(&app, req.to_request()).await.status();
    let out = s.get("/public/out.txt").await.ok();
    let out = out.map(|(b, _)| String::from_utf8(b.to_vec()).unwrap());
    (status.as_u16(), out)
}

/// Each test's URLs are its own: one event is admitted once per process.
const FLYER: &str = "/public/out.txt?source=%2Fnotes%2Fflyer.txt";

#[actix_web::test]
async fn a_changed_source_header_copies_nothing() {
    let url = format!("{FLYER}&t=changed");
    let got = copy(Some(&url), &url, Some("/private/diary.txt")).await;
    assert_eq!(got, (400, None));
}

/// The header alone is what an intercepted request could change, so a signed
/// request must name its source where the signature covers it.
#[actix_web::test]
async fn a_signed_copy_must_name_its_source_in_the_url() {
    let url = "/public/out.txt?t=header-only";
    let got = copy(Some(url), url, Some("/private/diary.txt")).await;
    assert_eq!(got, (400, None));
}

#[actix_web::test]
async fn a_changed_url_is_not_the_signers_request() {
    let signed = format!("{FLYER}&t=url");
    let sent = signed.replace("%2Fnotes%2Fflyer.txt", "%2Fprivate%2Fdiary.txt");
    let (status, out) = copy(Some(&signed), &sent, None).await;
    assert_eq!((status, out), (401, None));
}

#[actix_web::test]
async fn two_sources_in_the_url_are_refused() {
    let url = format!("{FLYER}&source=%2Fprivate%2Fdiary.txt");
    assert_eq!(copy(Some(&url), &url, None).await, (400, None));
}

#[actix_web::test]
async fn a_source_in_the_signed_url_is_copied() {
    for (tag, header) in [
        ("none", None),
        ("same", Some("/notes/flyer.txt")),
        ("absolute", Some("http://pod.example/notes/flyer.txt")),
        ("respelt", Some("/notes//flyer%2Etxt")),
    ] {
        let url = format!("{FLYER}&t={tag}");
        let got = copy(Some(&url), &url, header).await;
        assert_eq!(got, (201, Some("flyer".into())), "{tag}");
    }
}

/// The parameter holds what the header would: a percent-encoded path, encoded
/// once more as a query value.
#[actix_web::test]
async fn the_parameter_is_the_header_value_encoded() {
    let header = "/private/a%20b+c.txt";
    let url = "/public/out.txt?source=%2Fprivate%2Fa%2520b%2Bc.txt";
    let got = copy(Some(url), url, Some(header)).await;
    assert_eq!(got, (201, Some("spaced".into())));
}

/// Without a credential nothing is signed, and only public access applies.
#[actix_web::test]
async fn an_anonymous_copy_is_as_before() {
    let out = "/public/out.txt";
    let got = copy(None, out, Some("/public/open.txt")).await;
    assert_eq!(got, (201, Some("open".into())));
    let (status, made) = copy(None, out, Some("/private/diary.txt")).await;
    assert_eq!((status, made), (401, None));
    assert_eq!(copy(None, out, None).await, (400, None));
}
