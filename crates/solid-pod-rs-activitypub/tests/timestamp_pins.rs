//! Pins the SQLite text form of every timestamp the store writes, and the
//! forms it still reads, as literals.
//!
//! Rows written by earlier releases must stay readable, and the stored text
//! must not change shape: `delivery_queue.next_retry <= ?` compares TEXT
//! lexically, so a column holding two spellings of one instant would
//! silently mis-order.

use serde_json::json;
use solid_pod_rs_activitypub::store::OutboxRow;
use solid_pod_rs_activitypub::Store;

/// 2023-11-14T22:13:20Z.
const BASE: i64 = 1_700_000_000;

/// The only line that names the date/time library: build a UTC instant.
fn at(secs: i64, nanos: u32) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(secs, nanos).expect("in range")
}

/// Render an instant in the serde / JSON-LD form (`Z`, 0/3/6/9 fraction
/// digits).
fn show(dt: chrono::DateTime<chrono::Utc>) -> String {
    serde_json::to_value(dt)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

/// (nanoseconds, text the store binds)
const BOUND: [(u32, &str); 5] = [
    (0, "2023-11-14T22:13:20+00:00"),
    (120_000_000, "2023-11-14T22:13:20.120+00:00"),
    (123_456_000, "2023-11-14T22:13:20.123456+00:00"),
    (1, "2023-11-14T22:13:20.000000001+00:00"),
    (500_000, "2023-11-14T22:13:20.000500+00:00"),
];

#[tokio::test]
async fn bound_instants_are_stored_as_rfc3339_with_plus_00_00() {
    let s = Store::in_memory().await.unwrap();
    for (nanos, want) in BOUND {
        let (text, ty): (String, String) = sqlx::query_as("SELECT ?1, typeof(?1)")
            .bind(at(BASE, nanos))
            .fetch_one(s.pool())
            .await
            .unwrap();
        assert_eq!(text, want, "nanos {nanos}");
        assert_eq!(ty, "text");
    }
}

/// `YYYY-MM-DDTHH:MM:SS` + 0/3/6/9 digits + `+00:00`.
fn assert_stored_shape(text: &str) {
    let body = text
        .strip_suffix("+00:00")
        .unwrap_or_else(|| panic!("{text}"));
    let (secs, frac) = match body.split_once('.') {
        Some((s, f)) => (s, Some(f)),
        None => (body, None),
    };
    assert_eq!(secs.len(), 19, "{text}");
    assert_eq!(&secs[10..11], "T", "{text}");
    if let Some(f) = frac {
        assert!(matches!(f.len(), 3 | 6 | 9), "{text}");
    }
}

async fn raw(s: &Store, sql: &str, key: &str) -> (String, String) {
    sqlx::query_as(sql)
        .bind(key)
        .fetch_one(s.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn every_written_column_is_rfc3339_text() {
    let s = Store::in_memory().await.unwrap();
    s.cache_actor("a", &json!({})).await.unwrap();
    s.record_outbox("me", &json!({"id": "o1"})).await.unwrap();
    s.record_inbox("me", &json!({"id": "i1", "actor": "x"}))
        .await
        .unwrap();
    s.add_follower("me", "f1", None).await.unwrap();
    s.add_following("me", "t1").await.unwrap();
    let q = s.enqueue_delivery("o1", "https://r/inbox").await.unwrap();
    s.reschedule_delivery(q, 60, "boom").await.unwrap();

    for (sql, key) in [
        (
            "SELECT fetched_at, typeof(fetched_at) FROM actors WHERE id = ?1",
            "a",
        ),
        (
            "SELECT created_at, typeof(created_at) FROM outbox WHERE id = ?1",
            "o1",
        ),
        (
            "SELECT received_at, typeof(received_at) FROM inbox WHERE id = ?1",
            "i1",
        ),
        (
            "SELECT accepted_at, typeof(accepted_at) FROM followers WHERE follower_id = ?1",
            "f1",
        ),
        (
            "SELECT requested_at, typeof(requested_at) FROM following WHERE target_id = ?1",
            "t1",
        ),
        (
            "SELECT next_retry, typeof(next_retry) FROM delivery_queue WHERE activity_id = ?1",
            "o1",
        ),
    ] {
        let (text, ty) = raw(&s, sql, key).await;
        assert_eq!(ty, "text", "{sql}");
        assert_stored_shape(&text);
    }
}

/// Rows written by earlier releases, by SQLite's own `CURRENT_TIMESTAMP`
/// default, or by hand: every text spelling the store has to read back.
#[tokio::test]
async fn legacy_text_forms_read_back() {
    let s = Store::in_memory().await.unwrap();
    let forms = [
        ("2023-11-14 22:13:20", "2023-11-14T22:13:20Z"),
        ("2023-11-14 22:13:20.123", "2023-11-14T22:13:20.123Z"),
        ("2023-11-14 22:13", "2023-11-14T22:13:00Z"),
        ("2023-11-14T22:13", "2023-11-14T22:13:00Z"),
        ("2023-11-14T22:13:20", "2023-11-14T22:13:20Z"),
        ("2023-11-14T22:13:20.5", "2023-11-14T22:13:20.500Z"),
        ("2023-11-14 22:13:20Z", "2023-11-14T22:13:20Z"),
        ("2023-11-14 22:13:20.123456Z", "2023-11-14T22:13:20.123456Z"),
        ("2023-11-14 22:13:20+05:30", "2023-11-14T16:43:20Z"),
        ("2023-11-14T22:13Z", "2023-11-14T22:13:00Z"),
        ("2023-11-14T22:13:20Z", "2023-11-14T22:13:20Z"),
        ("2023-11-14T22:13:20+00:00", "2023-11-14T22:13:20Z"),
        ("2023-11-14T22:13:20.120+00:00", "2023-11-14T22:13:20.120Z"),
        (
            "2023-11-14T22:13:20.123456789Z",
            "2023-11-14T22:13:20.123456789Z",
        ),
        ("2023-11-14T22:13:20+05:30", "2023-11-14T16:43:20Z"),
    ];
    for (i, (stored, want)) in forms.iter().enumerate() {
        let id = format!("actor-{i}");
        sqlx::query("INSERT INTO actors (id, data, fetched_at) VALUES (?1, '{}', ?2)")
            .bind(&id)
            .bind(*stored)
            .execute(s.pool())
            .await
            .unwrap();
        let (_, got) = s.get_cached_actor(&id).await.unwrap().unwrap();
        assert_eq!(show(got), *want, "stored {stored:?}");
    }
}

#[tokio::test]
async fn sqlite_current_timestamp_default_reads_back() {
    let s = Store::in_memory().await.unwrap();
    sqlx::query("INSERT INTO actors (id, data) VALUES ('d', '{}')")
        .execute(s.pool())
        .await
        .unwrap();
    let (raw_text, ty): (String, String) =
        sqlx::query_as("SELECT fetched_at, typeof(fetched_at) FROM actors WHERE id = 'd'")
            .fetch_one(s.pool())
            .await
            .unwrap();
    assert_eq!(ty, "text");
    assert_eq!(raw_text.len(), 19, "{raw_text}");
    assert_eq!(&raw_text[10..11], " ", "{raw_text}");
    let (_, got) = s.get_cached_actor("d").await.unwrap().unwrap();
    assert_eq!(
        show(got),
        format!("{}T{}Z", &raw_text[..10], &raw_text[11..])
    );
}

#[tokio::test]
async fn integer_and_julian_day_columns_read_back() {
    let s = Store::in_memory().await.unwrap();
    sqlx::query("INSERT INTO actors (id, data, fetched_at) VALUES ('i', '{}', ?1)")
        .bind(BASE)
        .execute(s.pool())
        .await
        .unwrap();
    let (_, got) = s.get_cached_actor("i").await.unwrap().unwrap();
    assert_eq!(show(got), "2023-11-14T22:13:20Z");

    // julianday('2023-11-14 22:13:20') as a REAL.
    sqlx::query("INSERT INTO actors (id, data, fetched_at) VALUES ('j', '{}', 2460263.4259259259)")
        .execute(s.pool())
        .await
        .unwrap();
    let (_, got) = s.get_cached_actor("j").await.unwrap().unwrap();
    assert_eq!(show(got), JULIAN_EXPECTED);
}

/// What the Julian-day REAL above decodes to (f64 arithmetic, so a few
/// hundred nanoseconds short of the whole second).
const JULIAN_EXPECTED: &str = "2023-11-14T22:13:19.999992609Z";

#[tokio::test]
async fn unreadable_text_is_an_error_not_a_default() {
    let s = Store::in_memory().await.unwrap();
    for (i, bad) in ["garbage", "2023-11-14", "", "2023-13-45T00:00:00Z"]
        .iter()
        .enumerate()
    {
        let id = format!("bad-{i}");
        sqlx::query("INSERT INTO actors (id, data, fetched_at) VALUES (?1, '{}', ?2)")
            .bind(&id)
            .bind(*bad)
            .execute(s.pool())
            .await
            .unwrap();
        assert!(s.get_cached_actor(&id).await.is_err(), "{bad:?}");
    }
}

#[tokio::test]
async fn outbox_rows_serialise_created_at_with_z() {
    let row = OutboxRow {
        id: "o".into(),
        actor_id: "a".into(),
        activity: json!({}),
        created_at: at(BASE, 120_000_000),
        delivery_state: "pending".into(),
    };
    let v = serde_json::to_value(&row).unwrap();
    assert_eq!(v["created_at"], "2023-11-14T22:13:20.120Z");
    let back: OutboxRow = serde_json::from_value(v).unwrap();
    assert_eq!(back.created_at, at(BASE, 120_000_000));

    let s = Store::in_memory().await.unwrap();
    s.record_outbox("me", &json!({"id": "o1"})).await.unwrap();
    let rows = s.recent_outbox("me", 5).await.unwrap();
    let v = serde_json::to_value(&rows[0]).unwrap();
    let text = v["created_at"].as_str().unwrap();
    assert!(text.ends_with('Z') && text.len() >= 20, "{text}");
}

#[tokio::test]
async fn actor_cache_freshness_window() {
    let s = Store::in_memory().await.unwrap();
    s.cache_actor("a", &json!({})).await.unwrap();
    assert!(s
        .is_actor_cache_fresh("a", chrono::Duration::hours(1))
        .await
        .unwrap());
    // An entry from 2023 is stale against a one-hour window.
    sqlx::query("UPDATE actors SET fetched_at = '2023-11-14T22:13:20+00:00' WHERE id = 'a'")
        .execute(s.pool())
        .await
        .unwrap();
    assert!(!s
        .is_actor_cache_fresh("a", chrono::Duration::hours(1))
        .await
        .unwrap());
}
