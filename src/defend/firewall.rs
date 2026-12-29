//! Drop an address with nftables, in a table that only Homefield writes.
//!
//! The live element carries the decision that put it there. A receipt beside
//! the installation keeps the time of each block after the element is gone.

use std::{
    fs::{self, File},
    io::{self, Write},
    net::IpAddr,
    path::PathBuf,
    process::{Command, Stdio},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    actuation::adapters::address::{AddressRules, RuleUpdate},
    estate::snapshot::Snapshot,
    formats::{Document, Kind},
    ledger::timestamp,
};

const TABLE: &str = "homefield";
// A drop in any base chain is final, so a rule elsewhere that accepts open
// connections cannot save a session that a blocked address already has.
const RULES: &str = "\
add table inet homefield
add set inet homefield blocked4 { type ipv4_addr; }
add set inet homefield blocked6 { type ipv6_addr; }
add chain inet homefield input { type filter hook input priority -150; policy accept; }
flush chain inet homefield input
add rule inet homefield input ip saddr @blocked4 drop
add rule inet homefield input ip6 saddr @blocked6 drop
";

#[derive(Deserialize, Serialize)]
struct Receipt {
    at: DateTime<Utc>,
    applied: bool,
}

pub(crate) struct Firewall {
    receipts: PathBuf,
}

impl Firewall {
    pub(crate) fn open(receipts: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&receipts)?;
        Ok(Self { receipts })
    }

    /// Create the table and its rules. Addresses already blocked stay blocked.
    pub(crate) fn prepare(&self) -> io::Result<()> {
        nft(&["-f", "-"], RULES).map(drop)
    }

    fn receipt(&self, address: IpAddr, decision: &str) -> PathBuf {
        let decision = decision.trim_start_matches("sha256:");
        let address = address.to_string().replace(':', "_");
        self.receipts.join(format!("{address}-{decision}.json"))
    }

    fn write(&self, address: IpAddr, decision: &str, receipt: &Receipt) -> io::Result<()> {
        let mut pending = tempfile::NamedTempFile::new_in(&self.receipts)?;
        serde_json::to_writer(&mut pending, receipt)?;
        pending.flush()?;
        pending.as_file().sync_all()?;
        pending.persist(self.receipt(address, decision))?;
        File::open(&self.receipts)?.sync_all()
    }

    fn element(&self, address: IpAddr) -> io::Result<Option<String>> {
        let listed = json_output(&["-j", "list", "set", "inet", TABLE, set(address)])?;
        for object in listed["nftables"].as_array().into_iter().flatten() {
            for entry in object["set"]["elem"].as_array().into_iter().flatten() {
                let (value, owner) = match entry.get("elem") {
                    Some(entry) => (&entry["val"], entry["comment"].as_str()),
                    None => (entry, None),
                };
                if value.as_str().and_then(|text| text.parse().ok()) == Some(address) {
                    // An element without a decision was put there by hand.
                    return Ok(Some(owner.unwrap_or("unattributed").into()));
                }
            }
        }
        Ok(None)
    }

    /// Read the ruleset back from the kernel under the asset ID that lease or
    /// undo verification expects (`outside_address:observed` for an unmapped
    /// address, or the resolved asset ID when the address is in the inventory).
    pub(crate) fn observe_as(
        &mut self,
        id: Option<&str>,
        address: IpAddr,
        now: DateTime<Utc>,
    ) -> io::Result<Snapshot> {
        let now = timestamp(now);
        let observed = json!({
            "kind": "asset", "spec": "adf/0.1",
            "id": id.unwrap_or("outside_address:observed"),
            "type": "outside_address", "owner": "person:owner", "address": address,
            "criticality": 0, "depends_on": [], "dependents": [], "reachable_by": [],
            "tags": [], "shared_writable": false, "source": "source:kernel-ruleset",
            "confirmed": now, "fresh_for": "1m",
            "facts": [{
                "name": "blocked", "value": self.enforced(address)?,
                "source": "source:kernel-ruleset", "confirmed": now, "fresh_for": "1m"
            }]
        });
        let observed = Document::from_value(observed, Kind::Asset).map_err(io::Error::other)?;
        Snapshot::new([observed]).map_err(io::Error::other)
    }

    /// Whether the kernel holds both the address and the rule that drops it.
    fn enforced(&self, address: IpAddr) -> io::Result<bool> {
        let chain = json_output(&["-j", "list", "chain", "inet", TABLE, "input"])?;
        let wanted = format!("@{}", set(address));
        let dropped = chain["nftables"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|object| object["rule"]["expr"].as_array())
            .any(|rule| {
                rule.iter().any(|part| part["match"]["right"] == wanted)
                    && rule.iter().any(|part| part.get("drop").is_some())
            });
        Ok(dropped && self.element(address)?.is_some())
    }
}

impl AddressRules for Firewall {
    fn read(&mut self, address: IpAddr) -> io::Result<Option<String>> {
        self.element(address)
    }

    fn install(&mut self, address: IpAddr, decision: &str, at: DateTime<Utc>) -> io::Result<()> {
        if self.element(address)?.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the address is already blocked",
            ));
        }
        // Written first, so that recovery can tell a block that reached the
        // kernel from one that did not by reading the live element.
        let mut receipt = Receipt { at, applied: false };
        self.write(address, decision, &receipt)?;
        nft(
            &["-f", "-"],
            &format!(
                "add element inet {TABLE} {} {{ {address} comment \"{decision}\" }}\n",
                set(address)
            ),
        )?;
        receipt.applied = true;
        self.write(address, decision, &receipt)
    }

    fn installed_at(
        &mut self,
        address: IpAddr,
        decision: &str,
    ) -> io::Result<Option<DateTime<Utc>>> {
        let receipt: Receipt = match fs::read(self.receipt(address, decision)) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let reached = receipt.applied || self.element(address)?.as_deref() == Some(decision);
        Ok(reached.then_some(receipt.at))
    }

    // Homefield holds its ledger lock here, so none of its processes can
    // change the element between the read and the delete.
    fn release(&mut self, address: IpAddr, expected: &str) -> io::Result<RuleUpdate> {
        let current = self.element(address)?;
        if current.as_deref() != Some(expected) {
            return Ok(RuleUpdate::Mismatch(current));
        }
        nft(
            &["-f", "-"],
            &format!(
                "delete element inet {TABLE} {} {{ {address} }}\n",
                set(address)
            ),
        )?;
        Ok(RuleUpdate::Applied)
    }

    /// Read the ruleset back from the kernel. A host cannot send itself a
    /// packet from someone else's address, so this is the closest check to
    /// the effect that it can make alone.
    fn observe(&mut self, address: IpAddr, now: DateTime<Utc>) -> io::Result<Snapshot> {
        self.observe_as(None, address, now)
    }

    fn observe_target(
        &mut self,
        resolved: Option<&str>,
        address: IpAddr,
        now: DateTime<Utc>,
    ) -> io::Result<Snapshot> {
        self.observe_as(resolved, address, now)
    }
}

fn set(address: IpAddr) -> &'static str {
    if address.is_ipv4() {
        "blocked4"
    } else {
        "blocked6"
    }
}

fn json_output(args: &[&str]) -> io::Result<Value> {
    Ok(serde_json::from_slice(&nft(args, "")?)?)
}

fn nft(args: &[&str], input: &str) -> io::Result<Vec<u8>> {
    let mut child = Command::new(program())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| io::Error::new(error.kind(), format!("could not run nft: {error}")))?;
    child
        .stdin
        .take()
        .expect("piped input")
        .write_all(input.as_bytes())?;
    let output = child.wait_with_output()?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(io::Error::other(format!(
            "nft failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

#[cfg(not(test))]
fn program() -> PathBuf {
    "nft".into()
}

#[cfg(test)]
thread_local! {
    /// Tests on this thread run this file in place of `nft`.
    pub(super) static PROGRAM: std::cell::RefCell<PathBuf> = const { std::cell::RefCell::new(PathBuf::new()) };
}

#[cfg(test)]
fn program() -> PathBuf {
    PROGRAM.with_borrow(Clone::clone)
}
