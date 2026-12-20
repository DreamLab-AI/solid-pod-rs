//! SP-WEBHOOK-NO-SSRF-GUARD: webhook delivery goes through the shared SSRF
//! check, pins the approved address and never follows a redirect.
//!
//! The receivers here listen on loopback, so the tests that need a delivery
//! to arrive opt in with an explicit loopback-only policy; the default
//! manager is strict.

#![cfg(feature = "notifications")]

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use solid_pod_rs::notifications::{ChangeNotification, WebhookChannelManager, WebhookDelivery};
use solid_pod_rs::security::ssrf::SsrfPolicy;

fn note() -> ChangeNotification {
    ChangeNotification {
        context: "https://www.w3.org/ns/activitystreams".into(),
        id: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        kind: "Update".into(),
        object: "https://pod.example/public/a.ttl".into(),
        published: chrono::Utc::now().to_rfc3339(),
    }
}

fn loopback_only() -> SsrfPolicy {
    SsrfPolicy::new().with_allow_loopback(true)
}

#[tokio::test]
async fn default_manager_refuses_a_loopback_webhook_without_connecting() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let mgr = WebhookChannelManager::new().with_max_attempts(1);
    let sub = mgr
        .subscribe("/public/", &format!("{}/hook", server.uri()))
        .await;
    let out = mgr.deliver_all(&note(), |t| t == "/public/").await;
    assert_eq!(out.len(), 1);
    assert!(
        matches!(out[0].1, WebhookDelivery::Refused { .. }),
        "a loopback target must be refused, got {:?}",
        out[0].1
    );
    // A refused target is dropped, like a 410: retrying cannot succeed.
    assert_eq!(mgr.active_subscriptions().await, 0, "{} kept", sub.id);
    // A refusal is the policy working, not the receiver failing.
    assert_eq!(mgr.consecutive_failures(), 0);
    server.verify().await;
}

#[tokio::test]
async fn private_metadata_and_odd_schemes_are_refused() {
    let mgr = WebhookChannelManager::new().with_max_attempts(1);
    for target in [
        "http://10.0.0.1/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:127.0.0.1]/hook",
        "http://[64:ff9b::a00:1]/hook",
        "http://2130706433/hook",
        "http://metadata.google.internal/",
        "file:///etc/passwd",
        "ftp://8.8.8.8/hook",
    ] {
        let out = mgr.deliver_one(target, &note()).await;
        assert!(
            matches!(out, WebhookDelivery::Refused { .. }),
            "{target} must be refused, got {out:?}"
        );
    }
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    // The receiver answers 302 to a second endpoint (also loopback, so the
    // policy would admit it): the second endpoint must never be contacted.
    let inner = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&inner)
        .await;
    let outer = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/hook"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", format!("{}/x", inner.uri())),
        )
        .expect(1)
        .mount(&outer)
        .await;

    let mgr = WebhookChannelManager::new()
        .with_ssrf_policy(loopback_only())
        .with_max_attempts(1);
    let out = mgr
        .deliver_one(&format!("{}/hook", outer.uri()), &note())
        .await;
    assert!(
        matches!(out, WebhookDelivery::TransientRetry { .. }),
        "a 3xx is not success, got {out:?}"
    );
    outer.verify().await;
    inner.verify().await;
}

#[tokio::test]
async fn a_redirect_to_a_private_address_is_not_followed() {
    let outer = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(307).insert_header("location", "http://10.0.0.1/steal"),
        )
        .expect(1)
        .mount(&outer)
        .await;
    let mgr = WebhookChannelManager::new()
        .with_ssrf_policy(loopback_only())
        .with_max_attempts(1);
    let out = mgr
        .deliver_one(&format!("{}/hook", outer.uri()), &note())
        .await;
    assert!(
        matches!(out, WebhookDelivery::TransientRetry { .. }),
        "got {out:?}"
    );
}

#[tokio::test]
async fn an_admitted_target_is_delivered() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/hook"))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&server)
        .await;
    let mgr = WebhookChannelManager::new().with_ssrf_policy(loopback_only());
    let out = mgr
        .deliver_one(&format!("{}/hook", server.uri()), &note())
        .await;
    assert_eq!(out, WebhookDelivery::Delivered { status: 202 });
}
