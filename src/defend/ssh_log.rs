//! Count failed SSH logins by source address in lines from the system log.

use std::{
    collections::{BTreeMap, VecDeque},
    net::IpAddr,
    sync::LazyLock,
};

use chrono::{DateTime, Duration, Utc};
use regex::Regex;

// A client chooses its user name, and the name is logged. The address is the
// last one on the line, which sshd writes after the name.
static FAILED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:[A-Z][a-z]{2} +\d+ [\d:]{8}|\d{4}-\S+) \S+ sshd(?:-session|-auth)?\[\d+\]: (?:message repeated (?P<times>\d+) times: \[ )?Failed (?:password|keyboard-interactive/pam) for .* from (?P<address>[0-9A-Fa-f.:]+) port \d+ ssh2\]?$",
    )
    .expect("fixed pattern")
});

static TRIED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:[A-Z][a-z]{2} +\d+ [\d:]{8}|\d{4}-\S+) \S+ sshd(?:-session|-auth)?\[\d+\]: (?:message repeated \d+ times: \[ )?(?:Invalid user |Failed \S+ for (?:invalid user )?)(?P<user>.*) from (?P<address>[0-9A-Fa-f.:]+) port \d+(?: ssh2\]?)?$",
    )
    .expect("fixed pattern")
});

/// The address behind an attempt to log in under exactly this name.
pub(crate) fn tried(line: &str, user: &str) -> Option<IpAddr> {
    let found = TRIED.captures(line.trim_end())?;
    let address: IpAddr = found["address"].parse().ok()?;
    (found["user"] == *user).then(|| address.to_canonical())
}

pub(crate) fn failed_login(line: &str) -> Option<(IpAddr, usize)> {
    let found = FAILED.captures(line.trim_end())?;
    let address: IpAddr = found["address"].parse().ok()?;
    let times = found
        .name("times")
        .map_or(Some(1), |times| times.as_str().parse().ok())?;
    Some((address.to_canonical(), times))
}

/// The rule behind an `auth.bruteforce` finding: enough failures from one
/// address inside the window.
pub(crate) struct Failures {
    threshold: usize,
    window: Duration,
    seen: BTreeMap<IpAddr, VecDeque<DateTime<Utc>>>,
}

impl Failures {
    pub(crate) fn new(threshold: usize, window: Duration) -> Self {
        Self {
            threshold,
            window,
            seen: BTreeMap::new(),
        }
    }

    pub(crate) fn record(&mut self, address: IpAddr, times: usize, at: DateTime<Utc>) {
        let seen = self.seen.entry(address).or_default();
        // Failures past the threshold add nothing, so memory stays bounded.
        seen.extend(std::iter::repeat_n(at, times.min(self.threshold)));
        while seen.len() > self.threshold {
            seen.pop_front();
        }
    }

    pub(crate) fn holds(&self, address: IpAddr, now: DateTime<Utc>) -> bool {
        self.seen.get(&address).is_some_and(|seen| {
            seen.iter().filter(|at| **at > now - self.window).count() >= self.threshold
        })
    }

    pub(crate) fn over(&mut self, now: DateTime<Utc>) -> Vec<IpAddr> {
        let oldest = now - self.window;
        self.seen
            .retain(|_, seen| seen.back().is_some_and(|last| *last > oldest));
        self.seen
            .keys()
            .copied()
            .filter(|address| self.holds(*address, now))
            .collect()
    }

    /// Start a new count once an address has been dealt with.
    pub(crate) fn clear(&mut self, address: IpAddr) {
        self.seen.remove(&address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(message: &str) -> String {
        format!("Dec 29 04:30:00 host sshd[12]: {message}")
    }

    #[test]
    fn reads_the_address_sshd_wrote() {
        let address: IpAddr = "192.0.2.4".parse().unwrap();
        for message in [
            "Failed password for root from 192.0.2.4 port 22 ssh2",
            "Failed password for invalid user a b from 192.0.2.4 port 22 ssh2",
            // The user name imitates another client's address.
            "Failed password for invalid user x from 198.51.100.9 port 1 ssh2 from 192.0.2.4 port 22 ssh2",
            "Failed password for root from ::ffff:192.0.2.4 port 22 ssh2",
        ] {
            assert_eq!(failed_login(&line(message)), Some((address, 1)));
        }
        assert_eq!(
            failed_login(&line(
                "message repeated 3 times: [ Failed password for root from 192.0.2.4 port 22 ssh2]"
            )),
            Some((address, 3))
        );
        assert_eq!(
            failed_login(
                "2026-12-29T04:30:00.123456+00:00 host sshd-session[9]: Failed password for root from 2001:db8::1 port 22 ssh2"
            ),
            Some(("2001:db8::1".parse().unwrap(), 1))
        );
    }

    #[test]
    fn matches_only_the_whole_user_name() {
        let address = "192.0.2.4".parse().unwrap();
        for message in [
            "Invalid user decoy from 192.0.2.4 port 22",
            "Failed password for invalid user decoy from 192.0.2.4 port 22 ssh2",
            "Failed publickey for decoy from 192.0.2.4 port 22 ssh2",
        ] {
            assert_eq!(tried(&line(message), "decoy"), Some(address), "{message}");
        }
        for message in [
            "Invalid user decoy2 from 192.0.2.4 port 22",
            "Invalid user decoy from 198.51.100.9 port 1 from 192.0.2.4 port 22",
            "Accepted password for decoy from 192.0.2.4 port 22 ssh2",
        ] {
            assert_eq!(tried(&line(message), "decoy"), None, "{message}");
        }
    }

    #[test]
    fn ignores_other_lines() {
        for other in [
            line("Accepted password for root from 192.0.2.4 port 22 ssh2"),
            line("Invalid user Failed password for root from 192.0.2.4 port 22"),
            "Dec 29 04:30:00 host app[1]: sshd[2]: Failed password for root from 192.0.2.4 port 22 ssh2".into(),
        ] {
            assert_eq!(failed_login(&other), None, "{other}");
        }
    }

    #[test]
    fn counts_only_failures_inside_the_window() {
        let start = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let address = "192.0.2.4".parse().unwrap();
        let mut failures = Failures::new(3, Duration::minutes(10));
        failures.record(address, 2, start);
        assert!(failures.over(start).is_empty());
        failures.record(address, 1, start + Duration::minutes(5));
        assert_eq!(failures.over(start + Duration::minutes(5)), [address]);
        assert!(!failures.holds(address, start + Duration::minutes(10)));
        assert!(failures.over(start + Duration::minutes(10)).is_empty());
        failures.record(address, usize::MAX, start + Duration::minutes(11));
        assert!(failures.holds(address, start + Duration::minutes(11)));
        failures.clear(address);
        assert!(!failures.holds(address, start + Duration::minutes(11)));
    }
}
