//! Instants on the wire: one spelling, shared by every crate in the workspace.
//!
//! Every timestamp this project serialises (JSON and JSON-LD fields,
//! `xsd:dateTime` literals, SQLite text columns, CLI output) goes through the
//! functions here, so the text is identical wherever it is produced and
//! whichever date/time crate sits behind it. The formats are:
//!
//! | Function | Example | Used for |
//! |---|---|---|
//! | [`to_rfc3339`] | `2023-11-14T22:13:20.120+00:00` | `xsd:dateTime` literals, SQLite columns, MCP and CLI output |
//! | [`to_rfc3339_z`] | `2023-11-14T22:13:20.120Z` | JSON fields (the [`serde_rfc3339`] adapters) |
//! | [`to_rfc3339_secs_z`] | `2023-11-14T22:13:20Z` | ActivityStreams `published` |
//! | [`ymd`] | `2023-11-14` | human-readable dates |
//!
//! The fractional part is omitted when the instant falls on a whole second,
//! and is otherwise written with 3, 6 or 9 digits (the shortest of those that
//! is exact). It is never trimmed digit by digit, so a stored instant sorts
//! as text in the same order as it does as time.
//!
//! The types are those of the [`time`] crate, re-exported so that dependants
//! name one version.
//!
//! ```
//! use solid_pod_rs::timestamp::{self, OffsetDateTime};
//!
//! let at = OffsetDateTime::from_unix_timestamp_nanos(1_700_000_000_120_000_000).unwrap();
//! assert_eq!(timestamp::to_rfc3339(at), "2023-11-14T22:13:20.120+00:00");
//! assert_eq!(timestamp::to_rfc3339_z(at), "2023-11-14T22:13:20.120Z");
//! assert_eq!(timestamp::parse_rfc3339("2023-11-14T22:13:20.12Z").unwrap(), at);
//! ```

use serde::{de, Deserialize, Deserializer, Serializer};
use time::format_description::{well_known::Rfc3339, BorrowedFormatItem};
use time::macros::format_description as fd;
use time::{PrimitiveDateTime, UtcOffset};

pub use time::{Duration, OffsetDateTime};

/// The current instant, in UTC.
///
/// On `wasm32-unknown-unknown` the clock comes from the JavaScript host.
pub fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// The instant `secs` whole seconds and `nanos` nanoseconds after the Unix
/// epoch, or `None` when it is out of range (or `nanos` is a second or more).
///
/// ```
/// use solid_pod_rs::timestamp;
/// let at = timestamp::from_unix(1_700_000_000, 1).unwrap();
/// assert_eq!(timestamp::to_rfc3339(at), "2023-11-14T22:13:20.000000001+00:00");
/// assert!(timestamp::from_unix(0, 1_000_000_000).is_none());
/// ```
pub fn from_unix(secs: i64, nanos: u32) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(secs)
        .ok()?
        .replace_nanosecond(nanos)
        .ok()
}

/// Seconds, `YYYY-MM-DDTHH:MM:SS`, of `at` in UTC.
fn seconds_text(at: OffsetDateTime) -> String {
    const SECONDS: &[BorrowedFormatItem<'static>] =
        fd!("[year]-[month]-[day]T[hour]:[minute]:[second]");
    at.to_offset(UtcOffset::UTC)
        .format(SECONDS)
        // A static description whose components every in-range `OffsetDateTime`
        // can supply; formatting cannot fail.
        .expect("an in-range OffsetDateTime always formats")
}

/// The fraction of `at` in UTC: empty on a whole second, else `.mmm`, `.uuuuuu`
/// or `.nnnnnnnnn`, whichever is the shortest that is exact.
fn fraction_text(at: OffsetDateTime) -> String {
    let nanos = at.to_offset(UtcOffset::UTC).nanosecond();
    // Whole milliseconds, then whole microseconds, then nanoseconds.
    let (millis, micros) = (nanos / 1_000_000, nanos / 1_000);
    if nanos == 0 {
        String::new()
    } else if millis * 1_000_000 == nanos {
        format!(".{millis:03}")
    } else if micros * 1_000 == nanos {
        format!(".{micros:06}")
    } else {
        format!(".{nanos:09}")
    }
}

/// RFC 3339 in UTC with a `+00:00` offset and a 0, 3, 6 or 9 digit fraction:
/// `2023-11-14T22:13:20+00:00`, `2023-11-14T22:13:20.120+00:00`.
pub fn to_rfc3339(at: OffsetDateTime) -> String {
    format!("{}{}+00:00", seconds_text(at), fraction_text(at))
}

/// RFC 3339 in UTC with a `Z` suffix and a 0, 3, 6 or 9 digit fraction:
/// `2023-11-14T22:13:20Z`, `2023-11-14T22:13:20.123456Z`.
pub fn to_rfc3339_z(at: OffsetDateTime) -> String {
    format!("{}{}Z", seconds_text(at), fraction_text(at))
}

/// RFC 3339 in UTC, truncated to whole seconds, with a `Z` suffix:
/// `2023-11-14T22:13:20Z`.
pub fn to_rfc3339_secs_z(at: OffsetDateTime) -> String {
    format!("{}Z", seconds_text(at))
}

/// The calendar date of `at` in UTC, `YYYY-MM-DD`.
pub fn ymd(at: OffsetDateTime) -> String {
    const DATE: &[BorrowedFormatItem<'static>] = fd!("[year]-[month]-[day]");
    at.to_offset(UtcOffset::UTC)
        .format(DATE)
        .expect("an in-range OffsetDateTime always formats")
}

/// Parse an RFC 3339 timestamp, normalised to UTC.
///
/// Accepts `Z` or `z` or a numeric offset (`+05:30`, `-00:00`, the colon-less
/// `+0530`), `T`, `t` or a space between date and time, a fraction of up to
/// nine digits, surrounding whitespace, a space before the `Z` or the offset,
/// and a `UTC` suffix. Years are `0000` to `9999`.
///
/// # Errors
///
/// [`time::error::Parse`] when `text` is not such a timestamp, or names an
/// instant that does not exist (month 13, 30 February, 24:00, a leap second
/// such as `:60`).
///
/// ```
/// use solid_pod_rs::timestamp::{parse_rfc3339, to_rfc3339_z};
/// let at = parse_rfc3339("2023-11-14T22:13:20+05:30").unwrap();
/// assert_eq!(to_rfc3339_z(at), "2023-11-14T16:43:20Z");
/// assert!(parse_rfc3339("2023-11-14").is_err());
/// ```
pub fn parse_rfc3339(text: &str) -> Result<OffsetDateTime, time::error::Parse> {
    let text = text.trim();
    let first = match OffsetDateTime::parse(text, &Rfc3339) {
        Ok(at) => return Ok(at.to_offset(UtcOffset::UTC)),
        Err(first) => first,
    };
    for format in LENIENT_OFFSET_FORMATS {
        if let Ok(at) = OffsetDateTime::parse(text, format) {
            return Ok(at.to_offset(UtcOffset::UTC));
        }
    }
    for format in LENIENT_UTC_FORMATS {
        if let Ok(at) = PrimitiveDateTime::parse(text, format) {
            return Ok(at.assume_utc());
        }
    }
    Err(first)
}

/// Offsets [`Rfc3339`] does not accept but earlier readers did: no colon
/// (`+0530`) or a space before the offset (`22:13:20 +05:30`).
const LENIENT_OFFSET_FORMATS: &[&[BorrowedFormatItem<'static>]] = &[
    fd!("[year]-[month]-[day][first [T][t][ ]][hour]:[minute]:[second][optional [.[subsecond]]][offset_hour sign:mandatory][offset_minute]"),
    fd!("[year]-[month]-[day][first [T][t][ ]][hour]:[minute]:[second][optional [.[subsecond]]] [offset_hour sign:mandatory]:[offset_minute]"),
    fd!("[year]-[month]-[day][first [T][t][ ]][hour]:[minute]:[second][optional [.[subsecond]]] [offset_hour sign:mandatory][offset_minute]"),
];

/// UTC spellings [`Rfc3339`] does not accept but earlier readers did: a space
/// before the `Z`, or a `UTC` suffix.
const LENIENT_UTC_FORMATS: &[&[BorrowedFormatItem<'static>]] = &[
    fd!("[year]-[month]-[day][first [T][t][ ]][hour]:[minute]:[second][optional [.[subsecond]]] [first [Z][z]]"),
    fd!("[year]-[month]-[day][first [T][t][ ]][hour]:[minute]:[second][optional [.[subsecond]]]UTC"),
    fd!("[year]-[month]-[day][first [T][t][ ]][hour]:[minute]:[second][optional [.[subsecond]]] UTC"),
];

/// Parse a timestamp as SQLite stores one in a `DATETIME` column, normalised
/// to UTC.
///
/// Accepts everything [`parse_rfc3339`] does, and the spellings SQLite and
/// hand-written SQL produce: `YYYY-MM-DD HH:MM[:SS[.fff]]` (the form of
/// `CURRENT_TIMESTAMP`) or with `T` between date and time, each with no offset
/// (read as UTC), a `Z`, or a `±HH:MM` offset.
pub fn parse_sqlite_text(text: &str) -> Option<OffsetDateTime> {
    if let Ok(at) = parse_rfc3339(text) {
        return Some(at);
    }
    let text = text.trim();
    for format in NAIVE_FORMATS {
        if let Ok(at) = PrimitiveDateTime::parse(text, format) {
            return Some(at.assume_utc());
        }
    }
    for format in OFFSET_FORMATS {
        if let Ok(at) = OffsetDateTime::parse(text, format) {
            return Some(at.to_offset(UtcOffset::UTC));
        }
    }
    None
}

/// Spellings with no offset, or a literal `Z`: read as UTC.
const NAIVE_FORMATS: &[&[BorrowedFormatItem<'static>]] = &[
    fd!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond]"),
    fd!("[year]-[month]-[day] [hour]:[minute]:[second]"),
    fd!("[year]-[month]-[day] [hour]:[minute]"),
    fd!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond]"),
    fd!("[year]-[month]-[day]T[hour]:[minute]:[second]"),
    fd!("[year]-[month]-[day]T[hour]:[minute]"),
    fd!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond]Z"),
    fd!("[year]-[month]-[day] [hour]:[minute]:[second]Z"),
    fd!("[year]-[month]-[day] [hour]:[minute]Z"),
    fd!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond]Z"),
    fd!("[year]-[month]-[day]T[hour]:[minute]:[second]Z"),
    fd!("[year]-[month]-[day]T[hour]:[minute]Z"),
];

/// Spellings with a numeric offset that [`parse_rfc3339`] does not cover.
const OFFSET_FORMATS: &[&[BorrowedFormatItem<'static>]] = &[
    fd!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond][offset_hour sign:mandatory]:[offset_minute]"),
    fd!("[year]-[month]-[day] [hour]:[minute]:[second][offset_hour sign:mandatory]:[offset_minute]"),
    fd!("[year]-[month]-[day] [hour]:[minute][offset_hour sign:mandatory]:[offset_minute]"),
    fd!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond][offset_hour sign:mandatory]:[offset_minute]"),
    fd!("[year]-[month]-[day]T[hour]:[minute]:[second][offset_hour sign:mandatory]:[offset_minute]"),
    fd!("[year]-[month]-[day]T[hour]:[minute][offset_hour sign:mandatory]:[offset_minute]"),
];

/// `#[serde(with = "solid_pod_rs::timestamp::serde_rfc3339")]` for an
/// [`OffsetDateTime`] field: written by [`to_rfc3339_z`], read by
/// [`parse_rfc3339`] and normalised to UTC.
///
/// For an `Option<OffsetDateTime>` field use
/// `#[serde(default, with = "solid_pod_rs::timestamp::serde_rfc3339::option")]`.
///
/// ```
/// use serde::{Deserialize, Serialize};
/// use solid_pod_rs::timestamp::OffsetDateTime;
///
/// #[derive(Serialize, Deserialize)]
/// struct Stamped {
///     #[serde(with = "solid_pod_rs::timestamp::serde_rfc3339")]
///     at: OffsetDateTime,
/// }
///
/// let s: Stamped = serde_json::from_str(r#"{"at":"2023-11-14T22:13:20.120+00:00"}"#).unwrap();
/// assert_eq!(serde_json::to_string(&s).unwrap(), r#"{"at":"2023-11-14T22:13:20.120Z"}"#);
/// ```
pub mod serde_rfc3339 {
    use super::*;

    /// Serialise as `to_rfc3339_z` text.
    pub fn serialize<S: Serializer>(at: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&to_rfc3339_z(*at))
    }

    /// Deserialise RFC 3339 text, normalised to UTC.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<OffsetDateTime, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse_rfc3339(&text).map_err(de::Error::custom)
    }

    /// The same for an `Option<OffsetDateTime>`; `null` is `None`.
    pub mod option {
        use super::*;

        /// Serialise `Some` as `to_rfc3339_z` text and `None` as `null`.
        pub fn serialize<S: Serializer>(
            at: &Option<OffsetDateTime>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match at {
                Some(at) => serializer.serialize_str(&to_rfc3339_z(*at)),
                None => serializer.serialize_none(),
            }
        }

        /// Deserialise RFC 3339 text or `null`.
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<OffsetDateTime>, D::Error> {
            Option::<String>::deserialize(deserializer)?
                .map(|text| parse_rfc3339(&text).map_err(de::Error::custom))
                .transpose()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fractions_are_three_six_or_nine_digits() {
        let cases = [
            (0, "2023-11-14T22:13:20"),
            (120_000_000, "2023-11-14T22:13:20.120"),
            (123_456_000, "2023-11-14T22:13:20.123456"),
            (500_000, "2023-11-14T22:13:20.000500"),
            (1, "2023-11-14T22:13:20.000000001"),
            (999_999_999, "2023-11-14T22:13:20.999999999"),
        ];
        for (nanos, base) in cases {
            let at = from_unix(1_700_000_000, nanos).unwrap();
            assert_eq!(to_rfc3339(at), format!("{base}+00:00"));
            assert_eq!(to_rfc3339_z(at), format!("{base}Z"));
        }
    }

    #[test]
    fn non_utc_input_is_written_in_utc() {
        let at = parse_rfc3339("2023-11-14T22:13:20+05:30").unwrap();
        assert_eq!(to_rfc3339(at), "2023-11-14T16:43:20+00:00");
        assert_eq!(ymd(at), "2023-11-14");
    }

    #[test]
    fn secs_z_truncates_the_fraction() {
        let at = from_unix(1_700_000_000, 999_000_000).unwrap();
        assert_eq!(to_rfc3339_secs_z(at), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn before_the_epoch() {
        let at = from_unix(-1, 500_000_000).unwrap();
        assert_eq!(to_rfc3339(at), "1969-12-31T23:59:59.500+00:00");
        assert_eq!(at.unix_timestamp(), -1);
    }

    #[test]
    fn sqlite_spellings() {
        for (text, want) in [
            ("2023-11-14 22:13:20", "2023-11-14T22:13:20Z"),
            ("2023-11-14 22:13", "2023-11-14T22:13:00Z"),
            ("2023-11-14T22:13:20.5", "2023-11-14T22:13:20.500Z"),
            ("2023-11-14 22:13:20.123456Z", "2023-11-14T22:13:20.123456Z"),
            ("2023-11-14 22:13:20+05:30", "2023-11-14T16:43:20Z"),
            ("2023-11-14T22:13+05:30", "2023-11-14T16:43:00Z"),
        ] {
            assert_eq!(
                to_rfc3339_z(parse_sqlite_text(text).unwrap()),
                want,
                "{text}"
            );
        }
        for bad in ["", "garbage", "2023-11-14", "2023-13-45 00:00:00"] {
            assert!(parse_sqlite_text(bad).is_none(), "{bad:?}");
        }
    }
}
