//! Pins the invite file's timestamp text and proves files written by earlier
//! releases still load.

use solid_pod_rs_idp::{Invite, InviteStore};
use solid_pod_rs_server::cli::FileInviteStore;

/// Build an instant from Unix seconds and nanoseconds.
fn at(secs: i64, nanos: u32) -> solid_pod_rs::timestamp::OffsetDateTime {
    solid_pod_rs::timestamp::from_unix(secs, nanos).expect("in range")
}

/// The serde / JSON text of an instant.
fn show(dt: solid_pod_rs::timestamp::OffsetDateTime) -> String {
    solid_pod_rs::timestamp::to_rfc3339_z(dt)
}

fn sha256_hex(token: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn write_invites(root: &std::path::Path, body: &str) {
    let dir = root.join(".server");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("invites.json"), body).unwrap();
}

#[tokio::test]
async fn invite_file_text_for_an_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let store = FileInviteStore::new(dir.path());
    store
        .insert(Invite {
            token: "tok".into(),
            max_uses: Some(3),
            expires_at: Some(at(1_700_003_600, 120_000_000)),
        })
        .await
        .unwrap();
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(store.path()).unwrap()).unwrap();
    let rec = &v[sha256_hex("tok")];
    assert_eq!(rec["expiresAt"], "2023-11-14T23:13:20.120Z");
    let created = rec["created"].as_str().unwrap();
    assert!(created.ends_with('Z') && created.len() >= 20, "{created}");
    // The expiry survives a round trip.
    let got = store.get("tok").await.unwrap().unwrap();
    assert_eq!(show(got.expires_at.unwrap()), "2023-11-14T23:13:20.120Z");
}

/// A file as an earlier release wrote it (chrono's serde text), with a
/// second record in the offset spelling and a legacy plaintext-keyed one.
#[tokio::test]
async fn invite_file_written_by_an_earlier_release_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let hash = sha256_hex("tok-a");
    let body = format!(
        r#"{{
  "{hash}": {{
    "tokenSha256": "{hash}",
    "created": "2023-11-14T22:13:20.123456789Z",
    "maxUses": 1,
    "uses": 0,
    "note": "",
    "expiresAt": "2023-11-14T23:13:20Z"
  }},
  "legacy-plain-token": {{
    "created": "2023-11-14T22:13:21+00:00",
    "maxUses": null,
    "uses": 2
  }}
}}"#
    );
    write_invites(dir.path(), &body);
    let store = FileInviteStore::new(dir.path());
    let rows = store.list().await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(show(rows[0].created), "2023-11-14T22:13:20.123456789Z");
    assert_eq!(show(rows[0].expires_at.unwrap()), "2023-11-14T23:13:20Z");
    assert_eq!(show(rows[1].created), "2023-11-14T22:13:21Z");
    assert!(rows[1].expires_at.is_none());
    let got = store.get("tok-a").await.unwrap().unwrap();
    assert_eq!(show(got.expires_at.unwrap()), "2023-11-14T23:13:20Z");
}

#[tokio::test]
async fn invite_file_with_a_malformed_timestamp_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    write_invites(
        dir.path(),
        r#"{"h": {"created": "yesterday", "maxUses": null}}"#,
    );
    assert!(FileInviteStore::new(dir.path()).list().await.is_err());
}
