// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Typed Cedar extension scalars. Wire decoding always revalidates their payload.

use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;
use serde::{Deserialize, Serialize};

/// A closed, typed extension envelope; ordinary strings and objects cannot alias it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ExtensionValue {
    /// Cedar's `ipaddr` type.
    Ip(CedarIp),
    /// Cedar's fixed-point `decimal` type.
    Decimal(CedarDecimal),
    /// Cedar's UTC millisecond `datetime` type.
    Datetime(CedarDatetime),
    /// Cedar's signed millisecond `duration` type.
    Duration(CedarDuration),
}

/// A UTC instant. Every i64 millisecond instant is reachable through `offset`,
/// even though the constructor accepts only four-digit calendar years.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CedarDatetime {
    epoch: i64,
}

/// A signed duration in exact milliseconds.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CedarDuration {
    ms: i64,
}

/// Invalid time extension syntax, calendar value, or checked arithmetic.
#[derive(Debug, thiserror::Error)]
pub enum InvalidCedarTime {
    /// Syntax or a date/time component is invalid.
    #[error("invalid Cedar datetime or duration")]
    Invalid,
    /// The result is outside signed-i64 milliseconds.
    #[error("Cedar time arithmetic overflow")]
    Overflow,
}

impl FromStr for CedarDatetime {
    type Err = InvalidCedarTime;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        use InvalidCedarTime::Invalid;
        // Validate Cedar's grammar before invoking calendar helpers, not their
        // broader RFC3339 parser (which accepts unsupported precision/offsets).
        let digits = |start, end| -> Result<u32, InvalidCedarTime> {
            let part = text.get(start..end).ok_or(Invalid)?;
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Invalid);
            }
            part.parse().map_err(|_| Invalid)
        };
        if text.get(4..5) != Some("-") || text.get(7..8) != Some("-") {
            return Err(Invalid);
        }
        let year = i32::try_from(digits(0, 4)?).map_err(|_| Invalid)?;
        let date =
            chrono::NaiveDate::from_ymd_opt(year, digits(5, 7)?, digits(8, 10)?).ok_or(Invalid)?;
        let (hour, minute, second, ms, zone) = if text.len() == 10 {
            (0, 0, 0, 0, "Z")
        } else {
            if text.get(10..11) != Some("T")
                || text.get(13..14) != Some(":")
                || text.get(16..17) != Some(":")
            {
                return Err(Invalid);
            }
            let (ms, zone) = if text.get(19..20) == Some(".") {
                (digits(20, 23)?, text.get(23..).ok_or(Invalid)?)
            } else {
                (0, text.get(19..).ok_or(Invalid)?)
            };
            (digits(11, 13)?, digits(14, 16)?, digits(17, 19)?, ms, zone)
        };
        let instant = date
            .and_hms_milli_opt(hour, minute, second, ms)
            .ok_or(Invalid)?;
        let offset = if zone == "Z" {
            0
        } else {
            if zone.len() != 5 || !matches!(zone.get(..1), Some("+") | Some("-")) {
                return Err(Invalid);
            }
            let parse = |start, end| -> Result<i64, InvalidCedarTime> {
                let part = zone.get(start..end).ok_or(Invalid)?;
                if !part.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Invalid);
                }
                part.parse().map_err(|_| Invalid)
            };
            let h = parse(1, 3)?;
            let m = parse(3, 5)?;
            if h >= 24 || m >= 60 {
                return Err(Invalid);
            }
            let magnitude = h
                .checked_mul(60)
                .and_then(|v| v.checked_add(m))
                .and_then(|v| v.checked_mul(60_000))
                .ok_or(Invalid)?;
            if zone.starts_with('-') {
                magnitude.checked_neg().ok_or(Invalid)?
            } else {
                magnitude
            }
        };
        Ok(Self {
            epoch: instant
                .and_utc()
                .timestamp_millis()
                .checked_sub(offset)
                .ok_or(InvalidCedarTime::Overflow)?,
        })
    }
}

impl FromStr for CedarDuration {
    type Err = InvalidCedarTime;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        use InvalidCedarTime::{Invalid, Overflow};
        let negative = text.starts_with('-');
        let mut rest = text.strip_prefix('-').unwrap_or(text);
        if rest.is_empty() {
            return Err(Invalid);
        }
        let mut components = [0_u64; 5];
        let mut next = 0;
        while !rest.is_empty() {
            let count = rest.bytes().take_while(u8::is_ascii_digit).count();
            if count == 0 {
                return Err(Invalid);
            }
            let quantity = rest
                .get(..count)
                .ok_or(Invalid)?
                .parse::<u64>()
                .map_err(|_| Overflow)?;
            rest = rest.get(count..).ok_or(Invalid)?;
            let (index, suffix) = if rest.starts_with("ms") {
                (4, "ms")
            } else if rest.starts_with('d') {
                (0, "d")
            } else if rest.starts_with('h') {
                (1, "h")
            } else if rest.starts_with('m') {
                (2, "m")
            } else if rest.starts_with('s') {
                (3, "s")
            } else {
                return Err(Invalid);
            };
            if index < next {
                return Err(Invalid);
            }
            *components.get_mut(index).ok_or(Invalid)? = quantity;
            next = index.checked_add(1).ok_or(Invalid)?;
            rest = rest.strip_prefix(suffix).ok_or(Invalid)?;
        }
        // Upstream permits i64::MIN in the millisecond component, but each
        // larger unit's positive product must independently fit i64.
        let mut ms = 0_i64;
        for (index, (quantity, factor)) in components
            .into_iter()
            .zip([86_400_000_i64, 3_600_000, 60_000, 1_000, 1])
            .enumerate()
            .rev()
        {
            if index == 4 && negative {
                ms = i64::try_from(i128::from(quantity).checked_neg().ok_or(Overflow)?)
                    .map_err(|_| Overflow)?;
                continue;
            }
            let term = i64::try_from(quantity)
                .ok()
                .and_then(|v| v.checked_mul(factor))
                .ok_or(Overflow)?;
            ms = if negative {
                ms.checked_sub(term)
            } else {
                ms.checked_add(term)
            }
            .ok_or(Overflow)?;
        }
        Ok(Self { ms })
    }
}

impl CedarDatetime {
    /// Add a duration without restricting the result to constructor calendar years.
    pub fn offset(&self, duration: &CedarDuration) -> Result<Self, InvalidCedarTime> {
        Ok(Self {
            epoch: self
                .epoch
                .checked_add(duration.ms)
                .ok_or(InvalidCedarTime::Overflow)?,
        })
    }

    /// Compute the exact signed difference.
    pub fn duration_since(&self, other: &Self) -> Result<CedarDuration, InvalidCedarTime> {
        Ok(CedarDuration {
            ms: self
                .epoch
                .checked_sub(other.epoch)
                .ok_or(InvalidCedarTime::Overflow)?,
        })
    }

    /// Floor to UTC midnight, including for dates before the Unix epoch.
    pub fn to_date(&self) -> Result<Self, InvalidCedarTime> {
        Ok(Self {
            epoch: self
                .epoch
                .checked_sub(self.epoch.rem_euclid(86_400_000))
                .ok_or(InvalidCedarTime::Overflow)?,
        })
    }

    /// Nonnegative UTC time since midnight.
    pub const fn to_time(&self) -> CedarDuration {
        CedarDuration {
            ms: self.epoch.rem_euclid(86_400_000),
        }
    }
}

impl CedarDuration {
    /// Whole units truncated toward zero. Callers supply a positive unit size.
    pub fn whole_units(&self, milliseconds: i64) -> Result<i64, InvalidCedarTime> {
        self.ms
            .checked_div(milliseconds)
            .ok_or(InvalidCedarTime::Overflow)
    }
}

impl Serialize for CedarDuration {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&alloc::format!("{}ms", self.ms))
    }
}

impl<'de> Deserialize<'de> for CedarDuration {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = alloc::string::String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// A Cedar decimal, stored as its exact signed 64-bit value scaled by 10,000.
///
/// Semantics and canonical formatting follow cedar-policy-core's decimal.rs at
/// 315b192a446f628b80700d3761ee6e64cf153ee5, including negative subunit values.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CedarDecimal {
    scaled: i64,
}

/// Invalid Cedar decimal text.
#[derive(Debug, thiserror::Error)]
pub enum InvalidCedarDecimal {
    /// Missing digits or decimal point, or an unsupported character.
    #[error("invalid Cedar decimal: expected -?[0-9]+.[0-9]+")]
    Grammar,
    /// More than four fractional digits, even if the excess digits are zero.
    #[error("invalid Cedar decimal: at most 4 fractional digits are supported")]
    Precision,
    /// The exact scaled value cannot fit in a signed 64-bit integer.
    #[error("overflow when converting to Cedar decimal")]
    Overflow,
}

impl FromStr for CedarDecimal {
    type Err = InvalidCedarDecimal;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (whole, fraction) = text.split_once('.').ok_or(InvalidCedarDecimal::Grammar)?;
        let digits = whole.strip_prefix('-').unwrap_or(whole);
        if digits.is_empty()
            || fraction.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || !fraction.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(InvalidCedarDecimal::Grammar);
        }
        let factor = match fraction.len() {
            1 => 1_000,
            2 => 100,
            3 => 10,
            4 => 1,
            _ => return Err(InvalidCedarDecimal::Precision),
        };
        let whole = whole
            .parse::<i64>()
            .ok()
            .and_then(|value| value.checked_mul(10_000))
            .ok_or(InvalidCedarDecimal::Overflow)?;
        let fraction = fraction
            .parse::<i64>()
            .ok()
            .and_then(|value| value.checked_mul(factor))
            .ok_or(InvalidCedarDecimal::Overflow)?;
        // The text's sign matters even when the integer component is zero.
        let scaled = if text.starts_with('-') {
            whole.checked_sub(fraction)
        } else {
            whole.checked_add(fraction)
        }
        .ok_or(InvalidCedarDecimal::Overflow)?;
        Ok(Self { scaled })
    }
}

impl fmt::Display for CedarDecimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let magnitude = self.scaled.unsigned_abs();
        if self.scaled.is_negative() {
            f.write_str("-")?;
        }
        write!(f, "{}.{:04}", magnitude / 10_000, magnitude % 10_000)
    }
}

impl Serialize for CedarDecimal {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CedarDecimal {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = alloc::string::String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// A Cedar IP address and prefix, retaining host bits for identity.
///
/// Semantics follow cedar-policy-core's ipaddr extension at
/// bcb8bd93a292b59ae8f1dcf53b9b4176a2d3405d (the integration suite's pin).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CedarIp {
    addr: IpAddr,
    prefix: u8,
}

/// Invalid Cedar IP text.
#[derive(Debug, thiserror::Error)]
#[error("invalid Cedar IP address or CIDR prefix")]
pub struct InvalidCedarIp;

impl FromStr for CedarIp {
    type Err = InvalidCedarIp;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() > 43 || (text.contains(':') && text.contains('.')) {
            return Err(InvalidCedarIp);
        }
        let (address, prefix) = text
            .split_once('/')
            .map_or((text, None), |(addr, prefix)| (addr, Some(prefix)));
        let addr: IpAddr = address.parse().map_err(|_| InvalidCedarIp)?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(prefix) => {
                if prefix.is_empty()
                    || prefix.len() > if addr.is_ipv4() { 2 } else { 3 }
                    || !prefix.bytes().all(|b| b.is_ascii_digit())
                    || (prefix.starts_with('0') && prefix != "0")
                {
                    return Err(InvalidCedarIp);
                }
                let prefix: u8 = prefix.parse().map_err(|_| InvalidCedarIp)?;
                if prefix > max {
                    return Err(InvalidCedarIp);
                }
                prefix
            }
        };
        Ok(Self { addr, prefix })
    }
}

impl CedarIp {
    /// Whether this value belongs to the IPv4 family.
    pub const fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    /// Whether this value belongs to the IPv6 family.
    pub const fn is_ipv6(&self) -> bool {
        self.addr.is_ipv6()
    }

    /// Whether the entire range is loopback.
    pub const fn is_loopback(&self) -> bool {
        self.addr.is_loopback() && self.prefix >= if self.is_ipv4() { 8 } else { 128 }
    }

    /// Whether the entire range is multicast.
    pub const fn is_multicast(&self) -> bool {
        self.addr.is_multicast() && self.prefix >= if self.is_ipv4() { 4 } else { 8 }
    }

    /// Whether the entire receiver range is contained by `parent`.
    pub fn is_in_range(&self, parent: &Self) -> bool {
        if self.prefix < parent.prefix {
            return false;
        }
        match (self.addr, parent.addr) {
            (IpAddr::V4(child), IpAddr::V4(parent_addr)) => {
                let mask = u32::MAX
                    .checked_shr(u32::from(parent.prefix))
                    .map_or(u32::MAX, |host| !host);
                u32::from(child) & mask == u32::from(parent_addr) & mask
            }
            (IpAddr::V6(child), IpAddr::V6(parent_addr)) => {
                let mask = u128::MAX
                    .checked_shr(u32::from(parent.prefix))
                    .map_or(u128::MAX, |host| !host);
                u128::from(child) & mask == u128::from(parent_addr) & mask
            }
            _ => false,
        }
    }
}

impl fmt::Display for CedarIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.addr {
            IpAddr::V4(addr) => write!(f, "{addr}")?,
            // IpAddr's formatter can emit dotted IPv4-mapped IPv6, which Cedar
            // deliberately rejects on ingress. Keep the wire form hexadecimal.
            IpAddr::V6(addr) => {
                for (index, segment) in addr.segments().iter().enumerate() {
                    if index != 0 {
                        f.write_str(":")?;
                    }
                    write!(f, "{segment:x}")?;
                }
            }
        }
        write!(f, "/{}", self.prefix)
    }
}

impl Serialize for CedarIp {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CedarIp {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = alloc::string::String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString as _;

    #[test]
    fn decimal_canonical_text_preserves_every_scaled_digit() -> Result<(), InvalidCedarDecimal> {
        for (text, canonical) in [
            ("-922337203685477.5808", "-922337203685477.5808"),
            ("922337203685477.5807", "922337203685477.5807"),
            ("900719925474.0993", "900719925474.0993"),
            ("-000.0001", "-0.0001"),
            ("-0.0123", "-0.0123"),
            ("001.2", "1.2000"),
            ("1.003", "1.0030"),
            ("-00.0000", "0.0000"),
        ] {
            let decimal: CedarDecimal = text.parse()?;
            assert_eq!(decimal.to_string(), canonical);
            assert_eq!(canonical.parse::<CedarDecimal>()?, decimal);
        }
        let leading_zeros = alloc::format!("{}1.0", "0".repeat(1_000));
        assert_eq!(leading_zeros.parse::<CedarDecimal>()?, "1.0".parse()?);
        Ok(())
    }
}
