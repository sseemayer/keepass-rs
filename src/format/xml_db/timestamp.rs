use base64::{engine::general_purpose as base64_engine, Engine as _};
use jiff::{civil::DateTime, SignedDuration};
use serde::{Deserialize, Serialize, Serializer};

/// In KDBX4, timestamps are stored as seconds, Base64 encoded, since 0001-01-01 00:00:00.
/// This function returns the epoch baseline used by KDBX for date serialization.
pub fn get_epoch_baseline() -> DateTime {
    jiff::civil::date(1, 1, 1).at(0, 0, 0, 0)
}

#[derive(Debug, Clone, Copy)]
pub enum TimestampMode {
    Base64,
    Iso8601,
}

#[derive(Debug)]
pub struct Timestamp {
    pub mode: TimestampMode,
    pub time: DateTime,
}

impl Timestamp {
    pub fn new_base64(time: DateTime) -> Self {
        Timestamp {
            mode: TimestampMode::Base64,
            time,
        }
    }

    pub fn new_iso8601(time: DateTime) -> Self {
        Timestamp {
            mode: TimestampMode::Iso8601,
            time,
        }
    }
}

impl Default for Timestamp {
    fn default() -> Self {
        Timestamp::new_base64(crate::db::Times::epoch())
    }
}

impl From<Timestamp> for DateTime {
    fn from(t: Timestamp) -> Self {
        t.time
    }
}

impl From<DateTime> for Timestamp {
    fn from(t: DateTime) -> Self {
        // always use base64 for serialization since that seems to be most compatible with keepass
        Timestamp::new_base64(t)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let t = String::deserialize(deserializer)?;

        // Some writers leave a timestamp empty when it does not apply: Passbolt's
        // KDBX export puts `<ExpiryTime></ExpiryTime>` on every entry that never
        // expires. KeePass reads that as the epoch baseline, so do the same here
        // instead of slicing an empty buffer below.
        if t.is_empty() {
            return Ok(Timestamp::new_base64(get_epoch_baseline()));
        }

        match DateTime::strptime("%Y-%m-%dT%H:%M:%SZ", &t) {
            Ok(ndt) => Ok(Timestamp::new_iso8601(ndt)),

            // If we don't have a valid ISO 8601 string, assume we have found a Base64 encoded int.
            _ => {
                let v = base64_engine::STANDARD
                    .decode(t)
                    .map_err(serde::de::Error::custom)?;

                // Cast the decoded base64 Vec into the array expected by i64::from_le_bytes
                let mut a: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 0];
                if v.len() < a.len() {
                    return Err(serde::de::Error::custom(
                        "timestamp: the base64 value is shorter than 8 bytes",
                    ));
                }
                #[allow(clippy::indexing_slicing)] // checked above: at least 8 bytes
                a.copy_from_slice(&v[0..8]);
                // The seconds come from the file, so they can be any i64, also one that no date can hold.
                let ndt = get_epoch_baseline()
                    .checked_add(SignedDuration::from_secs(i64::from_le_bytes(a)))
                    .map_err(serde::de::Error::custom)?;

                Ok(Timestamp::new_base64(ndt))
            }
        }
    }
}

impl Serialize for Timestamp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.mode {
            TimestampMode::Iso8601 => {
                let s = self.time.strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
                serializer.serialize_str(&s)
            }
            TimestampMode::Base64 => {
                let seconds = self.time.duration_since(get_epoch_baseline()).as_secs();
                let b = seconds.to_le_bytes();
                let b64 = base64_engine::STANDARD.encode(b);
                serializer.serialize_str(&b64)
            }
        }
    }
}

#[allow(clippy::unwrap_used)]
#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Test<T>(T);

    #[test]
    fn test_deserialize_timestamp_iso8601() {
        let ts_str = "2023-10-05T12:34:56Z";
        let ts: Timestamp = quick_xml::de::from_str(ts_str).unwrap();
        assert_eq!(ts.time, "2023-10-05T12:34:56".parse::<DateTime>().unwrap());
        match ts.mode {
            TimestampMode::Iso8601 => (),
            _ => panic!("Expected Iso8601 mode"),
        }
    }

    #[test]
    fn test_deserialize_timestamp_base64() {
        let ts_str = "AQAAAAAAAAA="; // Base64 for 1 second since epoch
        let ts: Timestamp = quick_xml::de::from_str(ts_str).unwrap();
        assert_eq!(ts.time, get_epoch_baseline() + SignedDuration::from_secs(1));
        match ts.mode {
            TimestampMode::Base64 => (),
            _ => panic!("Expected Base64 mode"),
        }
    }

    #[test]
    fn test_deserialize_empty_timestamp_is_the_baseline() {
        use serde::de::value::{Error, StrDeserializer};
        use serde::de::IntoDeserializer;

        let de: StrDeserializer<'_, Error> = "".into_deserializer();
        let ts = Timestamp::deserialize(de).unwrap();
        assert_eq!(ts.time, get_epoch_baseline());
        match ts.mode {
            TimestampMode::Base64 => (),
            _ => panic!("Expected Base64 mode"),
        }
    }

    #[test]
    fn test_deserialize_short_base64_timestamp_is_an_error() {
        use serde::de::value::{Error, StrDeserializer};
        use serde::de::IntoDeserializer;

        // Four bytes, not the eight an i64 needs: an error, never a panic.
        let de: StrDeserializer<'_, Error> = "AQAAAA==".into_deserializer();
        assert!(Timestamp::deserialize(de).is_err());
    }

    #[test]
    fn test_deserialize_base64_timestamp_out_of_range_is_an_error() {
        use serde::de::value::{Error, StrDeserializer};
        use serde::de::IntoDeserializer;

        // Eight bytes that no date can hold: an error, never a panic.
        for seconds in [i64::MAX, i64::MIN] {
            let t = base64_engine::STANDARD.encode(seconds.to_le_bytes());
            let de: StrDeserializer<'_, Error> = t.as_str().into_deserializer();
            assert!(Timestamp::deserialize(de).is_err(), "{}", seconds);
        }
    }

    #[test]
    fn test_base64_timestamp_covers_the_years_1_to_9999() {
        // The bytes are fixed, so that a change of the date library cannot shift them.
        for (time, seconds) in [
            ("0001-01-01T00:00:00", 0_i64),
            ("1970-01-01T00:00:00", 62_135_596_800),
            ("2024-02-29T12:30:45", 63_844_806_645),
            ("9999-12-31T23:59:59", 315_537_897_599),
        ] {
            let b64 = base64_engine::STANDARD.encode(seconds.to_le_bytes());
            let ts: Timestamp = quick_xml::de::from_str(&b64).unwrap();
            assert_eq!(ts.time, time.parse::<DateTime>().unwrap());
            let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
            assert_eq!(serialized, format!("<Test>{b64}</Test>"));
        }
    }

    #[test]
    fn test_default_timestamp_is_the_unix_epoch() {
        assert_eq!(Timestamp::default().time.to_string(), "1970-01-01T00:00:00");
    }

    #[test]
    fn test_serialize_timestamp_iso8601() {
        let ts = Timestamp {
            mode: TimestampMode::Iso8601,
            time: "2023-10-05T12:34:56".parse::<DateTime>().unwrap(),
        };
        let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
        assert_eq!(serialized, "<Test>2023-10-05T12:34:56Z</Test>");
    }

    #[test]
    fn test_serialize_timestamp_base64() {
        let ts = Timestamp {
            mode: TimestampMode::Base64,
            time: get_epoch_baseline() + SignedDuration::from_secs(1),
        };

        let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
        assert_eq!(serialized, "<Test>AQAAAAAAAAA=</Test>");
    }
}
