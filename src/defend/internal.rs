//! Tell the owner's own networks from the outside.

use std::{fmt, net::IpAddr, str::FromStr};

use serde::{Deserialize, Serialize};

/// A network, written as `10.0.0.0/8`, or one address.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct Range {
    address: IpAddr,
    prefix: u32,
}

impl Range {
    fn contains(self, address: IpAddr) -> bool {
        let same = |one: u128, other: u128, width: u32| {
            // A shift by the whole width of the number is not defined.
            (one ^ other).checked_shr(width - self.prefix).unwrap_or(0) == 0
        };
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(one), IpAddr::V4(other)) => {
                same(u32::from(one).into(), u32::from(other).into(), 32)
            }
            (IpAddr::V6(one), IpAddr::V6(other)) => same(one.into(), other.into(), 128),
            _ => false,
        }
    }
}

impl FromStr for Range {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address
            .parse()
            .map_err(|_| format!("{text} is not a network such as 10.0.0.0/8"))?;
        // It would never match, because every address is compared as IPv4.
        if address.to_canonical() != address {
            return Err(format!("write {text} as an IPv4 network"));
        }
        let width = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix.parse().ok().filter(|prefix| *prefix <= width),
            None => Some(width),
        };
        let prefix = prefix.ok_or_else(|| format!("{text} has no valid prefix length"))?;
        Ok(Self { address, prefix })
    }
}

impl TryFrom<String> for Range {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<Range> for String {
    fn from(range: Range) -> Self {
        range.to_string()
    }
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

/// Whether the address is in a range reserved for private networks, or in one
/// that the owner named.
pub(super) fn is_internal(address: IpAddr, named: &[Range]) -> bool {
    let reserved = match address.to_canonical() {
        IpAddr::V4(address) => {
            let [first, second, ..] = address.octets();
            // 100.64.0.0/10 is shared address space, which cloud networks use.
            address.is_private() || address.is_link_local() || (first == 100 && second & 0xc0 == 64)
        }
        IpAddr::V6(address) => address.is_unique_local() || address.is_unicast_link_local(),
    };
    reserved || named.iter().any(|range| range.contains(address))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_private_and_named_networks() {
        let named: Vec<Range> = ["203.0.113.64/26", "2001:db8:1::/48", "198.51.100.7"]
            .map(|text| text.parse().unwrap())
            .into();
        for (address, inside) in [
            ("10.1.2.3", true),
            ("172.16.0.1", true),
            ("172.32.0.1", false),
            ("192.168.1.1", true),
            ("100.64.0.1", true),
            ("100.128.0.1", false),
            ("169.254.1.1", true),
            ("::ffff:10.0.0.1", true),
            ("fd00::1", true),
            ("fe80::1", true),
            ("203.0.113.127", true),
            ("203.0.113.63", false),
            ("2001:db8:1:2::1", true),
            ("2001:db8:2::1", false),
            ("198.51.100.7", true),
            ("198.51.100.8", false),
        ] {
            let address = address.parse().unwrap();
            assert_eq!(is_internal(address, &named), inside, "{address}");
        }
        let all: Range = "::/0".parse().unwrap();
        assert!(all.contains("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn reads_only_networks() {
        for text in [
            "",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/-1",
            "network/8",
            "::ffff:203.0.113.64/122",
        ] {
            assert!(text.parse::<Range>().is_err(), "{text}");
        }
        let range: Range = serde_json::from_str("\"10.0.0.0/8\"").unwrap();
        assert_eq!(serde_json::to_string(&range).unwrap(), "\"10.0.0.0/8\"");
    }
}
