//! The addresses this host answers on, as the kernel lists them.

use std::{
    collections::BTreeSet,
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub(super) fn addresses() -> io::Result<Vec<IpAddr>> {
    let mut found = BTreeSet::from([
        IpAddr::from(Ipv4Addr::LOCALHOST),
        IpAddr::from(Ipv6Addr::LOCALHOST),
    ]);
    found.extend(v4(&fs::read_to_string("/proc/net/fib_trie")?));
    match fs::read_to_string("/proc/net/if_inet6") {
        Ok(listed) => found.extend(v6(&listed)),
        // The file is missing where IPv6 is turned off.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok(found.into_iter().collect())
}

/// A leaf line names an address, and the line after it says what it is.
fn v4(trie: &str) -> Vec<IpAddr> {
    let mut leaf: Option<IpAddr> = None;
    let mut found = Vec::new();
    for line in trie.lines() {
        let line = line.trim();
        if let Some(address) = line.strip_prefix("|-- ") {
            leaf = address.parse().ok();
        } else if line == "/32 host LOCAL" {
            found.extend(leaf);
        }
    }
    found
}

fn v6(listed: &str) -> Vec<IpAddr> {
    listed
        .lines()
        .filter_map(|line| u128::from_str_radix(line.split(' ').next()?, 16).ok())
        .map(|bits| Ipv6Addr::from(bits).into())
        .collect()
}

#[test]
fn reads_the_kernel_lists() {
    let trie = "Local:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 192.0.2.0\n        /24 link UNICAST\n     |-- 192.0.2.7\n        /32 host LOCAL\n     |-- 192.0.2.255\n        /32 link BROADCAST\n";
    assert_eq!(v4(trie), ["192.0.2.7".parse::<IpAddr>().unwrap()]);
    let listed = "20010db8000000000000000000000007 02 40 00 80     eth0\n";
    assert_eq!(v6(listed), ["2001:db8::7".parse::<IpAddr>().unwrap()]);
}
