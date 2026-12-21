//! Characterisation of an OWNER DECISION in the estate audit register:
//! SP-WEBID-SCHEME-ONLY, the residual of the WebID issuer binding (options in
//! ADR-2002, note "2026-12-21 options note (estate audit wave 2,
//! w11-solid-pod)").
//!
//! The test asserts what the library does TODAY; it does not say that is
//! right. Its name ends `_pinned_pending_owner_decision` and its doc comment
//! names the assertion that flips under each option.

#![cfg(feature = "oidc")]

use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::Serialize;

use solid_pod_rs::oidc::{
    check_webid_profile_declares_issuer, verify_access_token, CnfClaim, TokenVerifyKey,
};

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    exp: u64,
    iat: u64,
    webid: &'a str,
    client_id: &'a str,
    cnf: CnfClaim,
}

/// SP-WEBID-SCHEME-ONLY (residual). A Solid-OIDC access token from issuer
/// `https://op.example` for the WebID `https://alice.example/profile/card#me`
/// is accepted by `verify_access_token`, although that WebID's profile names
/// a different issuer (`https://alice-op.example`). The binding check
/// (`check_webid_profile_declares_issuer`, and `verify_webid_issuer_binding`
/// around it) would refuse the pair, but no verification path calls it, so
/// any issuer whose keys a caller trusts can assert any WebID.
///
/// The server itself dispatches no OIDC access token today (SP-OIDC-02), so
/// this is library behaviour, seen by embedders that call
/// `verify_access_token`.
///
/// Option 1 (the library binds by default: `verify_access_token` or a new
/// default entry point fetches the profile through a `WebIdProfileSource`
/// and calls the check): the first assertion flips to a refusal, and the
/// API gains a profile source parameter. Option 2 (the binding stays the
/// embedder's explicit second step, documented on `verify_access_token`):
/// this test stays as it is and gains a comment.
#[test]
fn today_a_token_whose_webid_profile_does_not_declare_its_issuer_is_accepted_pinned_pending_owner_decision(
) {
    let secret = b"owner-decision-pinned-secret";
    let issuer = "https://op.example";
    let webid = "https://alice.example/profile/card#me";
    let jkt = "JKT-PINNED";
    let now = 1_800_000_000u64;
    let token = encode(
        &Header::new(Algorithm::HS256),
        &Claims {
            iss: issuer,
            sub: webid,
            aud: "solid",
            exp: now + 3600,
            iat: now,
            webid,
            client_id: "https://app.example/id",
            cnf: CnfClaim { jkt: jkt.into() },
        },
        &EncodingKey::from_secret(secret).unwrap(),
    )
    .unwrap();

    // The WebID's profile names another issuer.
    let profile = format!(
        r#"{{
            "@context": {{"solid": "http://www.w3.org/ns/solid/terms#"}},
            "@id": "{webid}",
            "solid:oidcIssuer": {{"@id": "https://alice-op.example"}}
        }}"#
    );

    // TODAY: accepted.
    let verified = verify_access_token(
        &token,
        &TokenVerifyKey::Symmetric(secret.to_vec()),
        issuer,
        jkt,
        now,
    )
    .expect("accepted today without consulting the profile");
    assert_eq!(verified.webid, webid);
    assert_eq!(verified.iss, issuer);

    // Control: the binding check, had it been called, refuses this pair, and
    // accepts the issuer the profile does declare.
    assert!(check_webid_profile_declares_issuer(profile.as_bytes(), webid, issuer).is_err());
    assert!(check_webid_profile_declares_issuer(
        profile.as_bytes(),
        webid,
        "https://alice-op.example"
    )
    .is_ok());
}
