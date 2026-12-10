#![cfg(feature = "tokio-runtime")]
//! Pins every serialised timestamp format produced or accepted by the core
//! crate, as string literals, so that the date/time dependency behind them
//! can change without the wire format moving.
//!
//! Expected values are literals on purpose: they must never be recomputed
//! through the library under test.

#[cfg(feature = "export-jsonld")]
use solid_pod_rs::export::{PodExportBundle, PodExportEntry};
use solid_pod_rs::ldp::server_managed_triples;
use solid_pod_rs::storage::ResourceMeta;

/// 2023-11-14T22:13:20Z.
const BASE: i64 = 1_700_000_000;

/// The only line that names the date/time library: build a UTC instant.
fn at(secs: i64, nanos: u32) -> solid_pod_rs::timestamp::OffsetDateTime {
    solid_pod_rs::timestamp::from_unix(secs, nanos).expect("in range")
}

/// (nanoseconds, `to_rfc3339()` text, serde text)
const FORMS: [(u32, &str, &str); 5] = [
    (0, "2023-11-14T22:13:20+00:00", "2023-11-14T22:13:20Z"),
    (
        120_000_000,
        "2023-11-14T22:13:20.120+00:00",
        "2023-11-14T22:13:20.120Z",
    ),
    (
        123_456_000,
        "2023-11-14T22:13:20.123456+00:00",
        "2023-11-14T22:13:20.123456Z",
    ),
    (
        1,
        "2023-11-14T22:13:20.000000001+00:00",
        "2023-11-14T22:13:20.000000001Z",
    ),
    (
        500_000,
        "2023-11-14T22:13:20.000500+00:00",
        "2023-11-14T22:13:20.000500Z",
    ),
];

fn meta(modified: solid_pod_rs::timestamp::OffsetDateTime) -> ResourceMeta {
    let mut m = ResourceMeta::new("e", 3, "text/plain");
    m.modified = modified;
    m
}

#[test]
fn ldp_dcterms_modified_and_stat_mtime_literals() {
    for (nanos, rfc3339, _) in FORMS {
        let nt =
            server_managed_triples("http://x/y", at(BASE, nanos), 42, false, &[]).to_ntriples();
        assert!(
            nt.contains(&format!(
                "\"{rfc3339}\"^^<http://www.w3.org/2001/XMLSchema#dateTime>"
            )),
            "nanos {nanos}: {nt}"
        );
        assert!(
            nt.contains("\"1700000000\"^^<http://www.w3.org/2001/XMLSchema#integer>"),
            "nanos {nanos}: {nt}"
        );
    }
}

#[test]
fn ldp_stat_mtime_floors_before_the_epoch() {
    let nt = server_managed_triples("http://x/y", at(-1, 500_000_000), 0, false, &[]).to_ntriples();
    assert!(nt.contains("\"1969-12-31T23:59:59.500+00:00\"^^"), "{nt}");
    assert!(
        nt.contains("\"-1\"^^<http://www.w3.org/2001/XMLSchema#integer>"),
        "{nt}"
    );
}

#[test]
fn resource_meta_serialises_modified_as_z_with_3_6_9_digit_fractions() {
    for (nanos, _, serde_text) in FORMS {
        let v = serde_json::to_value(meta(at(BASE, nanos))).unwrap();
        assert_eq!(v["modified"], serde_text, "nanos {nanos}");
    }
}

#[cfg(feature = "export-jsonld")]
#[test]
fn export_bundle_serialises_every_timestamp_field() {
    let bundle = PodExportBundle {
        context: "c".into(),
        pod_base: "https://p/".into(),
        generated_at: at(BASE, 120_000_000),
        includes_private: false,
        entries: vec![PodExportEntry {
            path: "/a".into(),
            content_type: "text/plain".into(),
            etag: "e".into(),
            created: at(BASE, 0),
            modified: at(BASE, 123_456_000),
            body_base64: String::new(),
        }],
    };
    let v = serde_json::to_value(&bundle).unwrap();
    assert_eq!(v["generated_at"], "2023-11-14T22:13:20.120Z");
    assert_eq!(v["entries"][0]["created"], "2023-11-14T22:13:20Z");
    assert_eq!(v["entries"][0]["modified"], "2023-11-14T22:13:20.123456Z");
    let back: PodExportBundle = serde_json::from_value(v).unwrap();
    assert_eq!(back.generated_at, at(BASE, 120_000_000));
    assert_eq!(back.entries[0].modified, at(BASE, 123_456_000));
}

fn parse_modified(text: &str) -> Option<String> {
    let v = serde_json::json!({
        "etag": "e", "modified": text, "size": 0, "content_type": "t", "links": []
    });
    serde_json::from_value::<ResourceMeta>(v)
        .ok()
        .map(|m| solid_pod_rs::timestamp::to_rfc3339_z(m.modified))
}

/// Inputs every RFC 3339 reader must accept, with the UTC text they
/// normalise to.
#[test]
fn deserialisation_accepts_rfc3339_forms() {
    let accepted = [
        ("2023-11-14T22:13:20Z", "2023-11-14T22:13:20Z"),
        ("2023-11-14T22:13:20z", "2023-11-14T22:13:20Z"),
        ("2023-11-14T22:13:20+00:00", "2023-11-14T22:13:20Z"),
        ("2023-11-14T22:13:20-00:00", "2023-11-14T22:13:20Z"),
        ("2023-11-14T22:13:20+05:30", "2023-11-14T16:43:20Z"),
        ("2023-11-14T22:13:20-08:00", "2023-11-15T06:13:20Z"),
        ("2023-11-14t22:13:20Z", "2023-11-14T22:13:20Z"),
        ("2023-11-14 22:13:20Z", "2023-11-14T22:13:20Z"),
        ("2023-11-14 22:13:20+00:00", "2023-11-14T22:13:20Z"),
        ("2023-11-14T22:13:20.5Z", "2023-11-14T22:13:20.500Z"),
        ("2023-11-14T22:13:20.123456Z", "2023-11-14T22:13:20.123456Z"),
        (
            "2023-11-14T22:13:20.123456789Z",
            "2023-11-14T22:13:20.123456789Z",
        ),
        ("2023-11-14T22:13:20.120+00:00", "2023-11-14T22:13:20.120Z"),
        ("1969-12-31T23:59:59.500Z", "1969-12-31T23:59:59.500Z"),
        ("0000-01-01T00:00:00Z", "0000-01-01T00:00:00Z"),
        ("9999-12-31T23:59:59Z", "9999-12-31T23:59:59Z"),
    ];
    for (input, want) in accepted {
        assert_eq!(parse_modified(input).as_deref(), Some(want), "{input:?}");
    }
}

#[test]
fn deserialisation_rejects_malformed_timestamps() {
    for input in [
        "2023-11-14T22:13:20+05",
        "2023-11-14T22:13:20.Z",
        "2023-11-14T22:13:20",
        "2023-11-14T22:13Z",
        "2023-11-14",
        "2023-11-14T24:00:00Z",
        "2023-02-30T00:00:00Z",
        "2023-11-14T22:13:20,5Z",
        "2023-11-14T22:13:20+24:00",
        "2023-11-14T22:13:20+5:30",
        "20231114T221320Z",
        "",
        "not a date",
    ] {
        assert_eq!(parse_modified(input), None, "{input:?}");
    }
}

/// Inputs outside RFC 3339 that are still read, as the previous
/// implementation read them.
#[test]
fn deserialisation_lenient_extras() {
    let lenient = [
        ("2023-11-14T22:13:20+0530", "2023-11-14T16:43:20Z"),
        (
            "2023-11-14T22:13:20.1234567891Z",
            "2023-11-14T22:13:20.123456789Z",
        ),
        (" 2023-11-14T22:13:20Z", "2023-11-14T22:13:20Z"),
        ("2023-11-14T22:13:20Z ", "2023-11-14T22:13:20Z"),
        ("2023-11-14T22:13:20 Z", "2023-11-14T22:13:20Z"),
        ("2023-11-14T22:13:20 +00:00", "2023-11-14T22:13:20Z"),
        ("2023-11-14T22:13:20UTC", "2023-11-14T22:13:20Z"),
    ];
    for (input, want) in lenient {
        assert_eq!(parse_modified(input).as_deref(), Some(want), "{input:?}");
    }
}

/// Inputs the chrono-based reader accepted that the `time`-based reader
/// does not: a leap second (`:60`, which `time` cannot represent) and years
/// outside `0000`..=`9999` (chrono wrote `+10000` and `-0001`). Nothing in
/// this project writes them. Listed so the narrowing is a reviewed fact, not
/// an accident.
#[test]
fn deserialisation_no_longer_accepts_what_time_cannot_represent() {
    for input in [
        "2023-11-14T22:13:60Z",
        "+10000-01-01T00:00:00Z",
        "-0001-01-01T00:00:00Z",
    ] {
        assert_eq!(parse_modified(input), None, "{input:?}");
    }
}

/// Shape check for "now" stamps: `YYYY-MM-DDTHH:MM:SS` + 0/3/6/9 fraction
/// digits + the given suffix.
fn assert_now_shape(text: &str, suffix: &str) {
    let body = text
        .strip_suffix(suffix)
        .unwrap_or_else(|| panic!("{text}: suffix {suffix}"));
    let (secs, frac) = match body.split_once('.') {
        Some((s, f)) => (s, Some(f)),
        None => (body, None),
    };
    assert_eq!(secs.len(), 19, "{text}");
    assert_eq!(&secs[4..5], "-");
    assert_eq!(&secs[10..11], "T");
    assert_eq!(&secs[13..14], ":");
    if let Some(f) = frac {
        assert!(matches!(f.len(), 3 | 6 | 9), "{text}");
        assert!(f.bytes().all(|b| b.is_ascii_digit()), "{text}");
    }
}

#[test]
fn resource_meta_new_stamps_now_in_z_form() {
    let v = serde_json::to_value(ResourceMeta::new("e", 0, "t")).unwrap();
    assert_now_shape(v["modified"].as_str().unwrap(), "Z");
}

#[cfg(feature = "notifications")]
#[test]
fn change_notification_published_uses_plus_00_00() {
    use solid_pod_rs::notifications::ChangeNotification;
    use solid_pod_rs::storage::StorageEvent;
    let n =
        ChangeNotification::from_storage_event(&StorageEvent::Created("/a".into()), "https://p");
    assert_now_shape(&n.published, "+00:00");
}
