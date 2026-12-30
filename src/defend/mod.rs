//! Defend one Linux host. The SSH log is the sensor for intruder blocking and
//! reviewed eBPF shields protect against known kernel vulnerabilities. The gate
//! decides every action, and nftables or eBPF carries the decision out.
//!
//! No model takes part in this path.

mod decoy_watch;
mod firewall;
mod internal;
mod local;
mod receipt;
mod sessions;
pub(crate) mod shield;
mod ssh_log;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    net::IpAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::SystemTime,
};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    actuation::{
        adapters::{
            address::{self, AddressEstate, AddressRules, BLOCK, Block, RuleUpdate},
            shield::{
                self as shield_adapter, Attachment, CATALOG, Shield, ShieldControl, ShieldEstate,
                ShieldUpdate, all_shield_ids, find_shield, select_for_target,
            },
        },
        dispatch::{Dispatch, ExecutionFacts, Profile, Request},
        leases::{EarlyEnd, ExpiryUndo, LeaseTarget, UndoAttempt},
    },
    authority::{
        broker::LocalIssuer,
        canonical::{document_hash, sha256},
        store::{AuthorityStore, PolicyRequest},
    },
    catalog::Recheck,
    estate::{snapshot::Snapshot, store::EstateStore},
    formats::{Document, FormatError, Kind, Problem, decode_signing_draft},
    gate::decide::{RequestInput, RuntimeSnapshot},
    ledger::{Attribution, ResultKind, UndoBy, timestamp},
    mcp::findings::Findings,
    properties::first_estate::fact_schema,
};

use firewall::Firewall;
pub(crate) use internal::Range;
use sessions::{END, END_READER, End, EndReader, Sessions, Which};
use shield::KernelShields;
use ssh_log::Failures;

pub(crate) const SERVICE: &str = "service:ssh";
pub(crate) const HOST: &str = "host:local";
const SOURCE: &str = "source:ssh-log";
const SHIELD_SOURCE: &str = "source:kernel-version";
const SHIELD_CLASS: &str = "kernel.vulnerability";
const SHIELD_RULE: &str = "rule:kernel-cve";
const AGENT: &str = "agent:host-defender";
const SETTINGS: &str = "defend.json";

/// What a rule saw. Each rule is the registered producer of its classes.
#[derive(Clone, Copy, PartialEq)]
enum Signal {
    FailedLogins,
    DecoyUsed,
    /// The same rule, for an address inside the owner's own network. One
    /// machine there can carry the sessions of many people and services.
    DecoyUsedInside,
}

impl Signal {
    fn class(self) -> &'static str {
        match self {
            Self::FailedLogins => "auth.bruteforce",
            Self::DecoyUsed => "decoy.credential",
            Self::DecoyUsedInside => "decoy.internal",
        }
    }

    fn rule(self) -> &'static str {
        match self {
            Self::FailedLogins => "rule:ssh-failed-logins",
            Self::DecoyUsed | Self::DecoyUsedInside => "rule:ssh-decoy-login",
        }
    }
}

/// A finding as this pass raised it, with the rule's answer on a second look.
struct Raised {
    signal: Signal,
    finding: Document,
    recheck: Recheck,
}

const DECOY_USER: &str = "svc-backup-";

/// The user in a file that `Decoy::plant` wrote. Any other file is not a decoy.
fn planted_user(contents: &str) -> Option<&str> {
    let mut lines = contents.lines();
    let user = lines.next()?.strip_prefix("BACKUP_SSH_USER=")?;
    let name = user.strip_prefix(DECOY_USER)?;
    let password = lines.next()?.strip_prefix("BACKUP_SSH_PASSWORD=")?;
    let random = |text: &str, length| {
        text.len() == length && text.bytes().all(|byte| byte.is_ascii_hexdigit())
    };
    (random(name, 4) && random(password, 24)).then_some(user)
}

/// A credential that opens nothing. Nobody has a reason to try it, so one
/// attempt is enough.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Decoy {
    pub(crate) path: PathBuf,
    pub(crate) user: String,
}

impl Decoy {
    /// The decoy that an earlier setup left at this path, whether or not the
    /// settings still name it.
    pub(crate) fn planted(root: &Path, path: &Path) -> io::Result<Option<Self>> {
        if !path.is_file() {
            return Ok(None);
        }
        if root.join(SETTINGS).exists()
            && let Some(decoy) = Settings::read(root)?.decoy
            && decoy.path == path
        {
            return Ok(Some(decoy));
        }
        let contents = fs::read(path)?;
        Ok(
            planted_user(&String::from_utf8_lossy(&contents)).map(|user| Self {
                path: path.into(),
                user: user.into(),
            }),
        )
    }

    pub(crate) fn plant(path: PathBuf) -> io::Result<Self> {
        let mut random = [0; 14];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let random: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let (name, password) = random.split_at(4);
        let user = format!("{DECOY_USER}{name}");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("could not plant the decoy at {}: {error}", path.display()),
                )
            })?;
        write!(
            file,
            "BACKUP_SSH_USER={user}\nBACKUP_SSH_PASSWORD={password}\nBACKUP_SSH_PORT=22\n"
        )?;
        // Whichever account an intruder has, it can read this.
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        Ok(Self { path, user })
    }
}

/// Settings the owner can edit. They select what the rule watches. What the
/// defender may do is in the signed policy.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    pub(crate) log: PathBuf,
    pub(crate) failures: usize,
    pub(crate) window_minutes: i64,
    /// Addresses the owner depends on. The map lists each one as critical, so
    /// the gate never lets a block on it run without a person.
    pub(crate) keep: Vec<IpAddr>,
    #[serde(default)]
    pub(crate) decoy: Option<Decoy>,
    /// The owner's own networks, beside the ranges reserved for private use.
    #[serde(default)]
    pub(crate) internal: Vec<Range>,
}

impl Settings {
    pub(crate) fn read(root: &Path) -> io::Result<Self> {
        let settings: Self = serde_json::from_slice(&fs::read(root.join(SETTINGS))?)?;
        if settings.failures == 0 || !(1..=1440).contains(&settings.window_minutes) {
            return Err(invalid(
                "defend.json needs at least one failure and a window of 1 to 1440 minutes",
            ));
        }
        Ok(settings)
    }

    pub(crate) fn write(&self, root: &Path) -> io::Result<()> {
        fs::write(root.join(SETTINGS), serde_json::to_vec_pretty(self)?)
    }

    /// The host as the gate needs to see it, in the inventory format.
    pub(crate) fn inventory(&self, now: DateTime<Utc>) -> io::Result<Value> {
        Ok(self.inventory_with(local::addresses()?, now))
    }

    /// Refresh the locally managed host records in `estate` without discarding
    /// assets or write-access entries that the owner imported separately.
    pub(crate) fn refresh_inventory(
        &self,
        estate: &EstateStore,
        now: DateTime<Utc>,
    ) -> io::Result<()> {
        let mut fresh = self.inventory(now)?;
        let fresh_assets = fresh["assets"]
            .as_array()
            .expect("fixed inventory assets")
            .clone();
        let local_ids: BTreeSet<&str> = fresh_assets
            .iter()
            .filter_map(|asset| asset["id"].as_str())
            .collect();

        if let Some((observed, existing)) = estate.latest_observation(now)? {
            let existing_assets = existing["assets"].as_array().cloned().unwrap_or_default();
            if observed == now {
                let existing_ids: BTreeSet<&str> = existing_assets
                    .iter()
                    .filter_map(|asset| asset["id"].as_str())
                    .collect();
                if local_ids.iter().all(|id| existing_ids.contains(id)) {
                    return Ok(());
                }
            }
            let mut preserved = Vec::new();
            let mut preserved_ids = BTreeSet::new();
            for asset in existing_assets {
                let id = asset["id"].as_str().unwrap_or_default();
                let local_source = asset["source"] == "source:local-inventory";
                let managed = local_source
                    && (local_ids.contains(id) || id.starts_with("outside_address:keep-"));
                if !managed {
                    preserved_ids.insert(id.to_owned());
                    preserved.push(asset);
                }
            }
            let mut merged = Vec::with_capacity(fresh_assets.len() + preserved.len());
            for asset in fresh_assets {
                let id = asset["id"].as_str().unwrap_or_default();
                if !preserved_ids.contains(id) {
                    merged.push(asset);
                }
            }
            merged.extend(preserved);
            fresh["assets"] = Value::Array(merged);
            if let Some(write_access) = existing.get("write_access") {
                fresh["write_access"] = write_access.clone();
            }
        }
        estate.import(&fresh.to_string()).map(drop)
    }

    fn inventory_with(&self, own: Vec<IpAddr>, now: DateTime<Utc>) -> Value {
        let now = timestamp(now);
        let asset = |id: &str, kind: &str, criticality: u8| {
            json!({
                "kind": "asset", "spec": "adf/0.1", "id": id, "type": kind,
                "owner": "person:owner", "criticality": criticality,
                "depends_on": [], "dependents": [], "reachable_by": [], "tags": [],
                "shared_writable": false, "source": "source:local-inventory",
                "confirmed": now, "fresh_for": "1d", "facts": []
            })
        };
        let mut assets = vec![
            asset(HOST, "server", 1),
            asset(SERVICE, "service", 3),
            asset(SOURCE, "source", 1),
            asset(SHIELD_SOURCE, "source", 1),
            asset("source:local-inventory", "source", 1),
        ];
        for entry in CATALOG {
            assets.push(asset(entry.id, "data", 1));
        }
        // Blocking one of the host's own addresses would cut off its services.
        let kept: BTreeSet<IpAddr> = self.keep.iter().copied().chain(own).collect();
        for (index, address) in kept.iter().enumerate() {
            let id = format!("outside_address:keep-{}", index + 1);
            let mut kept = asset(&id, "outside_address", 3);
            kept["address"] = json!(address);
            assets.push(kept);
        }
        json!({"format": 1, "observed": now, "assets": assets})
    }
}

pub(crate) fn proposals() -> io::Result<Vec<Document>> {
    let drafts = decode_signing_draft(include_str!("policy.yaml")).map_err(invalid)?;
    drafts
        .as_array()
        .expect("fixed policy list")
        .iter()
        .map(|draft| {
            let kind = if draft["kind"] == "action_type" {
                Kind::ActionType
            } else {
                Kind::FindingClass
            };
            Document::from_value(draft.clone(), kind).map_err(invalid)
        })
        .collect()
}

pub(crate) fn request(
    action: &str,
    address: IpAddr,
    findings: &[&str],
    now: DateTime<Utc>,
) -> Value {
    json!({
        "kind": "action_request", "spec": "adf/0.1", "action_type": action,
        "target": format!("ip_address:{address}"), "arguments": {"where": SERVICE},
        "findings": findings, "requested_by": AGENT, "requested": timestamp(now),
    })
}

pub(crate) fn shield_request(
    action: &str,
    shield: &str,
    findings: &[&str],
    now: DateTime<Utc>,
) -> Value {
    json!({
        "kind": "action_request", "spec": "adf/0.1", "action_type": action,
        "target": HOST, "arguments": {"shield": shield},
        "findings": findings, "requested_by": AGENT, "requested": timestamp(now),
    })
}

/// Follow a log from its end, across rotation and truncation.
struct Tail {
    path: PathBuf,
    file: File,
    inode: u64,
    position: u64,
    partial: Vec<u8>,
}

impl Tail {
    fn open(path: &Path) -> io::Result<Self> {
        let mut file = File::open(path)?;
        let position = file.seek(SeekFrom::End(0))?;
        Ok(Self {
            path: path.into(),
            inode: file.metadata()?.ino(),
            file,
            position,
            partial: Vec::new(),
        })
    }

    fn lines(&mut self) -> io::Result<Vec<String>> {
        let mut bytes = std::mem::take(&mut self.partial);
        if self.file.metadata()?.len() < self.position {
            self.position = self.file.seek(SeekFrom::Start(0))?;
            bytes.clear();
        }
        self.position += self.file.read_to_end(&mut bytes)? as u64;
        // Finish the old file before moving to the one that replaced it.
        match fs::metadata(&self.path) {
            Ok(current) if current.ino() != self.inode => {
                self.file = File::open(&self.path)?;
                self.inode = self.file.metadata()?.ino();
                if !bytes.is_empty() && !bytes.ends_with(b"\n") {
                    bytes.push(b'\n');
                }
                self.position = self.file.read_to_end(&mut bytes)? as u64;
            }
            Ok(_) => {}
            // Rotation can leave a moment with no file at this path.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let end = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |last| last + 1);
        self.partial = bytes.split_off(end);
        Ok(String::from_utf8_lossy(&bytes)
            .lines()
            .map(Into::into)
            .collect())
    }
}

struct Facts<'a> {
    estate: &'a EstateStore,
    receipts: PathBuf,
    session_receipts: PathBuf,
    shield_receipts: PathBuf,
    finding: Option<(&'a Document, &'a str)>,
    rechecks: BTreeMap<String, Recheck>,
}

impl ExecutionFacts for Facts<'_> {
    fn runtime(&self, _: DateTime<Utc>) -> RuntimeSnapshot<'_> {
        RuntimeSnapshot {
            pause: Some(false),
            hourly_count: None,
            ledger_writable: true,
            rechecks: &self.rechecks,
        }
    }

    fn snapshot(&self, now: DateTime<Utc>) -> Result<Option<Snapshot>, FormatError> {
        self.estate
            .snapshot_at(now)
            .map(|entry| entry.map(|(_, snapshot)| snapshot))
            .map_err(unreadable)
    }

    fn effect_snapshot(
        &self,
        target: &str,
        arguments: &Value,
        now: DateTime<Utc>,
    ) -> Result<Option<Snapshot>, FormatError> {
        if target == HOST {
            let shield = arguments["shield"]
                .as_str()
                .ok_or_else(|| unreadable("the shield argument is missing"))?;
            return KernelShields::open(self.shield_receipts.clone())
                .and_then(|mut shields| shields.observe(shield, now))
                .map(Some)
                .map_err(unreadable);
        }
        let address = target
            .strip_prefix("ip_address:")
            .and_then(|address| address.parse().ok())
            .ok_or_else(|| unreadable("the target is not an address"))?;
        Firewall::open(self.receipts.clone(), self.session_receipts.clone())
            .and_then(|mut firewall| firewall.observe(address, now))
            .map(Some)
            .map_err(unreadable)
    }

    fn finding(&self, id: &str) -> Option<(&Document, &str)> {
        self.finding
            .filter(|(finding, _)| finding.value()["id"] == id)
    }
}

fn unreadable(error: impl ToString) -> FormatError {
    FormatError::new(Some(Kind::Asset), "", Problem::Invalid, error.to_string())
}

struct HostLeaseTarget {
    address: AddressEstate<Firewall>,
    shield: ShieldEstate<KernelShields>,
}

impl LeaseTarget for HostLeaseTarget {
    fn read(&mut self, undo: ExpiryUndo<'_>) -> io::Result<Map<String, Value>> {
        match undo.action_type {
            address::RELEASE => self.address.read(undo),
            shield_adapter::REMOVE => self.shield.read(undo),
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsupported lease action type",
            )),
        }
    }

    fn undo_if_unchanged(&mut self, undo: ExpiryUndo<'_>) -> io::Result<UndoAttempt> {
        match undo.action_type {
            address::RELEASE => self.address.undo_if_unchanged(undo),
            shield_adapter::REMOVE => self.shield.undo_if_unchanged(undo),
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsupported lease action type",
            )),
        }
    }

    fn observe(&mut self, undo: ExpiryUndo<'_>, now: DateTime<Utc>) -> io::Result<Snapshot> {
        match undo.action_type {
            address::RELEASE => self.address.observe(undo, now),
            shield_adapter::REMOVE => self.shield.observe(undo, now),
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsupported lease action type",
            )),
        }
    }
}

/// What happened in one pass, for the person watching.
#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub(crate) enum Event {
    Blocked {
        address: IpAddr,
        until: Value,
        verified: Value,
    },
    SessionsEnded {
        address: IpAddr,
        action: &'static str,
        verified: Value,
    },
    Held {
        address: IpAddr,
        action: &'static str,
        outcome: Value,
        decision: String,
    },
    Released {
        address: String,
        result: Value,
    },
    Failed {
        address: IpAddr,
        error: String,
    },
    Shielded {
        shield: String,
        cve: String,
        attachment: Attachment,
        turns_off: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        advice: Option<String>,
        until: Value,
        verified: Value,
    },
    ShieldHeld {
        shield: String,
        outcome: Value,
        decision: String,
    },
    ShieldRemoved {
        shield: String,
        result: Value,
    },
    ShieldReapplied {
        shield: String,
        attachment: Attachment,
        #[serde(skip_serializing_if = "Option::is_none")]
        advice: Option<String>,
    },
    ShieldFailed {
        shield: String,
        error: String,
    },
}

pub(crate) struct Defender {
    root: PathBuf,
    settings: Settings,
    log: Tail,
    failures: Failures,
    /// Addresses that used the decoy and have no answer yet.
    decoyed: BTreeSet<IpAddr>,
    read: Option<DateTime<Utc>>,
    mapped: Option<DateTime<Utc>>,
    /// A pass may have stopped between the kernel change and the ledger.
    recover: bool,
    /// Shields vanish on reboot, so check in-force shields once on startup.
    reapply: bool,
    /// Snapshot of shield receipts seen on the previous tick, so shields added
    /// or interrupted in another command trigger reconciliation and update
    /// `next_end`.
    shields_seen: Option<Vec<(String, u64, Option<SystemTime>)>>,
    /// When the next lease runs out. Nothing needs the store before then
    /// unless an address goes over the threshold.
    next_end: Option<DateTime<Utc>>,
}

impl Defender {
    pub(crate) fn open(root: &Path) -> io::Result<Self> {
        let settings = Settings::read(root)?;
        let log = Tail::open(&settings.log).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("could not read {}: {error}", settings.log.display()),
            )
        })?;
        firewall(root)?.prepare()?;
        shields(root)?;
        if let Some(decoy) = &settings.decoy
            && let Err(error) = decoy_watch::start(&decoy.path, session_receipts(root))
        {
            // The decoy itself still works, so carry on without this.
            eprintln!("homefield: cannot tell which session reads the decoy: {error}");
        }
        Ok(Self {
            root: root.into(),
            failures: Failures::new(
                settings.failures,
                Duration::minutes(settings.window_minutes),
            ),
            settings,
            log,
            decoyed: BTreeSet::new(),
            read: None,
            mapped: None,
            recover: true,
            reapply: true,
            shields_seen: None,
            next_end: None,
        })
    }

    /// Read new log lines, act on every address over the threshold, reapply
    /// active shields after a reboot, and end blocks and shields whose lease
    /// has run out. The store is open only while there is work, so the owner's
    /// commands can run in between.
    pub(crate) fn tick(
        &mut self,
        clock: impl Fn() -> DateTime<Utc>,
        open: impl FnOnce() -> io::Result<AuthorityStore>,
    ) -> io::Result<Vec<Event>> {
        let now = clock();
        let lines = self.log.lines()?;
        // Lines count from when they are read. After a long gap that says
        // nothing about when they were written, so the count starts over.
        let last = self.read.replace(now);
        let late = last.is_some_and(|last| now - last > Duration::minutes(1));
        for line in &lines {
            // One attempt is enough whenever it was made.
            if let Some(decoy) = &self.settings.decoy
                && let Some(address) = ssh_log::tried(line, &decoy.user)
            {
                self.decoyed.insert(address);
            }
            if late {
                continue;
            }
            if let Some((address, times)) = ssh_log::failed_login(line) {
                self.failures.record(address, times, now);
            }
        }
        let estate = EstateStore::open(self.root.join("estate"))?;
        if self.mapped.is_none_or(|at| now - at >= Duration::hours(1)) {
            self.settings.refresh_inventory(&estate, now)?;
            self.mapped = Some(now);
        }
        let over = self.failures.over(now);
        let ending = self.next_end.is_some_and(|end| end <= now);
        let shields_state = shield_receipt_state(&self.root);
        let shields_changed = shields_state != self.shields_seen;
        if over.is_empty()
            && self.decoyed.is_empty()
            && !ending
            && !self.recover
            && !self.reapply
            && !shields_changed
        {
            return Ok(Vec::new());
        }
        let mut store = open()?;
        let recover = std::mem::take(&mut self.recover);
        if (recover || shields_changed)
            && let Err(error) = reconcile_all(&self.root, &self.settings, &mut store, &estate)
        {
            self.recover = true;
            return Err(error);
        }
        if recover {
            // Only the decoy leads to ended sessions. Recovery itself changes
            // nothing, so finishing one is a new request to the gate.
            self.decoyed
                .extend(sessions::left_behind(&session_receipts(&self.root))?);
        }
        let mut events = self.release(&mut store, now)?;
        if std::mem::take(&mut self.reapply) {
            events.extend(self.reapply_shields(&mut store, &estate, &clock)?);
        }
        let decoyed = self.decoyed.iter().map(|at| {
            let signal = if internal::is_internal(*at, &self.settings.internal) {
                Signal::DecoyUsedInside
            } else {
                Signal::DecoyUsed
            };
            (*at, signal)
        });
        let over = over.into_iter().map(|at| (at, Signal::FailedLogins));
        for (address, signal) in decoyed.chain(over).collect::<Vec<_>>() {
            if let Err(error) =
                self.respond(&mut store, &estate, address, signal, &clock, &mut events)
            {
                self.recover = true;
                events.push(Event::Failed {
                    address,
                    error: error.to_string(),
                });
            }
            // One burst gets one answer. Further failures start a new count.
            self.failures.clear(address);
            self.decoyed.remove(&address);
        }
        self.shields_seen = shield_receipt_state(&self.root);
        self.next_end = None;
        for block in in_force(&mut store)? {
            let end = store.lease_status(&block.decision)?.lease_until;
            self.next_end = [self.next_end, end].into_iter().flatten().min();
        }
        for active in shields_in_force(&mut store)? {
            let end = store.lease_status(&active.decision)?.lease_until;
            self.next_end = [self.next_end, end].into_iter().flatten().min();
        }
        Ok(events)
    }

    fn release(&self, store: &mut AuthorityStore, now: DateTime<Utc>) -> io::Result<Vec<Event>> {
        let bindings = in_force(store)?
            .into_iter()
            .map(|block| (block.address, block.resolved))
            .collect();
        let mut target = HostLeaseTarget {
            address: AddressEstate::new(SERVICE.into(), bindings, firewall(&self.root)?),
            shield: ShieldEstate::new(HOST.into(), all_shield_ids(), shields(&self.root)?),
        };
        let ends = store
            .reconcile_leases(&mut target, &fact_schema().map_err(invalid)?, now)?
            .ends;
        let mut events = Vec::new();
        for end in &ends {
            let end = end.value();
            let decision = end["decision"].as_str().unwrap_or_default();
            let (decision, _) = store.ledger().dispatch_documents(decision)?;
            if decision["action_type"] == shield_adapter::LOAD {
                let shield = shield_name(decision["arguments"]["shield"].as_str().unwrap_or(""));
                events.push(Event::ShieldRemoved {
                    shield,
                    result: end["result"].clone(),
                });
            } else {
                events.push(Event::Released {
                    address: address_text(&decision["target"]).into(),
                    result: end["result"].clone(),
                });
            }
        }
        Ok(events)
    }

    /// Reapply any in-force shields whose pinned BPF links vanished on reboot,
    /// obtaining and rechecking fresh authorization through the Cedar gate.
    fn reapply_shields(
        &self,
        store: &mut AuthorityStore,
        estate: &EstateStore,
        clock: &impl Fn() -> DateTime<Utc>,
    ) -> io::Result<Vec<Event>> {
        let mut backend = shields(&self.root)?;
        let schema = fact_schema().map_err(invalid)?;
        let mut events = Vec::new();
        for active in shields_in_force(store)? {
            if !backend.needs_reboot_reapply(&active.shield, &active.decision)? {
                continue;
            }
            let name = shield_name(&active.shield);
            let now = clock();
            let observed = backend.observe(&active.shield, now)?;
            store.record_early_end(
                &active.decision,
                UndoBy::Condition,
                &schema,
                EarlyEnd {
                    result: ResultKind::Applied,
                    executed_at: now,
                    recorded_at: now,
                    observed: Some(&observed),
                },
            )?;
            match apply_shield_in(
                &self.root,
                &self.settings,
                store,
                estate,
                &active.shield,
                clock,
            ) {
                Ok(Event::Shielded {
                    shield,
                    attachment,
                    advice,
                    ..
                }) => events.push(Event::ShieldReapplied {
                    shield,
                    attachment,
                    advice,
                }),
                Ok(event) => events.push(event),
                Err(error) => events.push(Event::ShieldFailed {
                    shield: name,
                    error: error.to_string(),
                }),
            }
        }
        Ok(events)
    }

    /// Block the address first, so that it cannot come back while its
    /// sessions end. Only the decoy shows that whoever holds them is an
    /// intruder. Failed logins can come from someone else behind the address.
    /// From an internal address only the session that read the decoy is known
    /// to be theirs, and the policy leaves the others to a person.
    fn respond(
        &self,
        store: &mut AuthorityStore,
        estate: &EstateStore,
        address: IpAddr,
        signal: Signal,
        clock: &impl Fn() -> DateTime<Utc>,
        events: &mut Vec<Event>,
    ) -> io::Result<()> {
        let blocked = firewall(&self.root)?.read(address)?.is_some();
        let receipts = session_receipts(&self.root);
        let open = |which| sessions::open_from(&receipts, address, which);
        let sessions = signal != Signal::FailedLogins && open(Which::All)?;
        if blocked && !sessions {
            return Ok(());
        }
        let raised = self.raise(address, signal, clock())?;
        // A failure of one action must not keep the other from running.
        let block = if blocked {
            Ok(())
        } else {
            self.act(store, estate, address, BLOCK, &raised, clock())
                .map(|event| events.push(event))
        };
        if sessions && signal == Signal::DecoyUsedInside && open(Which::ReadDecoy)? {
            events.push(self.act(store, estate, address, END_READER, &raised, clock())?);
        }
        if sessions && open(Which::All)? {
            events.push(self.act(store, estate, address, END, &raised, clock())?);
        }
        block
    }

    fn raise(&self, address: IpAddr, signal: Signal, now: DateTime<Utc>) -> io::Result<Raised> {
        let mut evidence = json!({
            "class": signal.class(), "rule": signal.rule(), "address": address, "observed": timestamp(now),
        });
        if signal == Signal::FailedLogins {
            evidence["failures"] = json!(self.settings.failures);
            evidence["window_minutes"] = json!(self.settings.window_minutes);
        }
        let evidence = sha256(evidence.to_string().as_bytes());
        let finding = Document::from_value(
            json!({
                "kind": "finding", "spec": "adf/0.1",
                "id": format!("f-ssh-{}", &evidence[7..23]), "class": signal.class(),
                "subject": format!("ip_address:{address}"), "assets": [SERVICE],
                "property": null, "produced_by": signal.rule(), "sources": [SOURCE],
                "observed": timestamp(now), "evidence_ref": evidence,
            }),
            Kind::Finding,
        )
        .map_err(invalid)?;
        Findings::open(&self.root, false)?.submit(&finding, signal.rule())?;
        let holds = match signal {
            Signal::FailedLogins => self.failures.holds(address, now),
            Signal::DecoyUsed | Signal::DecoyUsedInside => self.decoyed.contains(&address),
        };
        Ok(Raised {
            signal,
            finding,
            recheck: if holds {
                Recheck::Holds
            } else {
                Recheck::Fails
            },
        })
    }

    /// Ask the gate for one action, and carry it out if the gate allows it.
    fn act(
        &self,
        store: &mut AuthorityStore,
        estate: &EstateStore,
        address: IpAddr,
        action: &'static str,
        raised: &Raised,
        now: DateTime<Utc>,
    ) -> io::Result<Event> {
        let id = raised.finding.value()["id"].as_str().unwrap_or_default();
        let facts = Facts {
            estate,
            receipts: receipts(&self.root),
            session_receipts: session_receipts(&self.root),
            shield_receipts: shield_receipts(&self.root),
            finding: Some((&raised.finding, raised.signal.rule())),
            rechecks: BTreeMap::from([(id.to_owned(), raised.recheck)]),
        };
        let schema = fact_schema().map_err(invalid)?;
        let settings = sha256(&serde_json::to_vec(&self.settings)?);
        let attribution = attribution(&settings);
        let request = request(action, address, &[id], now);
        let snapshot = facts.snapshot(now).map_err(invalid)?;
        let record = store.decide(
            &schema,
            PolicyRequest {
                now,
                request: RequestInput::Decoded(&request),
                runtime: facts.runtime(now),
                asking: None,
            },
            &attribution,
            || Ok(snapshot.as_ref()),
            |id| facts.finding(id),
        )?;
        let decision = &record.value()["document"];
        let allow = document_hash(decision).map_err(invalid)?;
        if decision["outcome"] != "allow" {
            return Ok(Event::Held {
                address,
                action,
                outcome: decision["outcome"].clone(),
                decision: allow,
            });
        }
        let resolved = decision["computed"]["target"].as_str().map(Into::into);
        let target = format!("ip_address:{address}");
        let request = Request {
            allow: &allow,
            target: &target,
            undo_of: None,
        };
        let dispatch = Dispatch {
            profile: Profile::Respond,
            schema: &schema,
            facts: &facts,
            attribution: &attribution,
        };
        if action == BLOCK {
            let issuer = address_issuer(&self.root, store, address, resolved)?;
            let done = dispatch
                .execute(store, &issuer, request, &mut Block)
                .map_err(io::Error::other)?;
            Ok(Event::Blocked {
                address,
                until: done.value()["lease_until"].clone(),
                verified: done.value()["verified"].clone(),
            })
        } else {
            let which = if action == END_READER {
                Which::ReadDecoy
            } else {
                Which::All
            };
            let issuer = session_issuer(&self.root, store, address, which, resolved);
            let done = match which {
                Which::All => dispatch.execute(store, &issuer, request, &mut End),
                Which::ReadDecoy => dispatch.execute(store, &issuer, request, &mut EndReader),
            }
            .map_err(io::Error::other)?;
            Ok(Event::SessionsEnded {
                address,
                action,
                verified: done.value()["verified"].clone(),
            })
        }
    }
}

/// Record any block or shield that reached the kernel before its evidence was
/// written. Without this it would have no lease and never end.
fn reconcile_all(
    root: &Path,
    settings: &Settings,
    store: &mut AuthorityStore,
    estate: &EstateStore,
) -> io::Result<()> {
    let finished: BTreeSet<String> = store
        .records()
        .iter()
        .map(Document::value)
        .filter(|record| record["event"] == "carried_out")
        .filter_map(|record| record["decision"].as_str().map(Into::into))
        .collect();
    let mut unfinished_blocks = Vec::new();
    let mut unfinished_sessions = Vec::new();
    let mut unfinished_readers = Vec::new();
    let mut unfinished_shields = Vec::new();
    for record in store.records() {
        let decision = &record.value()["document"];
        if record.value()["event"] != "decided"
            || decision["outcome"] != "allow"
            || decision["shadow"] != false
        {
            continue;
        }
        let allow = document_hash(decision).map_err(invalid)?;
        if finished.contains(&allow) {
            continue;
        }
        if let Some(unfinished) = match decision["action_type"].as_str() {
            Some(BLOCK) => Some(&mut unfinished_blocks),
            Some(END) => Some(&mut unfinished_sessions),
            Some(END_READER) => Some(&mut unfinished_readers),
            _ => None,
        } {
            if let Ok(address) = address_text(&decision["target"]).parse() {
                let resolved = decision["computed"]["target"].as_str().map(Into::into);
                unfinished.push((allow, address, resolved));
            }
        } else if decision["action_type"] == shield_adapter::LOAD
            && decision["target"] == HOST
            && decision["arguments"]["shield"].is_string()
        {
            unfinished_shields.push(allow);
        }
    }
    let settings_digest = sha256(&serde_json::to_vec(settings)?);
    let schema = fact_schema().map_err(invalid)?;
    let facts = Facts {
        estate,
        receipts: receipts(root),
        session_receipts: session_receipts(root),
        shield_receipts: shield_receipts(root),
        finding: None,
        rechecks: BTreeMap::new(),
    };
    for (allow, address, resolved) in unfinished_blocks {
        let issuer = address_issuer(root, store, address, resolved)?;
        Dispatch {
            profile: Profile::Hold,
            schema: &schema,
            facts: &facts,
            attribution: &attribution(&settings_digest),
        }
        .reconcile::<_, Block>(store, &issuer, &allow)
        .map_err(io::Error::other)?;
    }
    for (allow, address, resolved) in unfinished_sessions {
        let issuer = session_issuer(root, store, address, Which::All, resolved);
        Dispatch {
            profile: Profile::Respond,
            schema: &schema,
            facts: &facts,
            attribution: &attribution(&settings_digest),
        }
        .reconcile::<_, End>(store, &issuer, &allow)
        .map_err(io::Error::other)?;
    }
    for (allow, address, resolved) in unfinished_readers {
        let issuer = session_issuer(root, store, address, Which::ReadDecoy, resolved);
        Dispatch {
            profile: Profile::Respond,
            schema: &schema,
            facts: &facts,
            attribution: &attribution(&settings_digest),
        }
        .reconcile::<_, EndReader>(store, &issuer, &allow)
        .map_err(io::Error::other)?;
    }
    for allow in unfinished_shields {
        let issuer = shield_issuer(root, store, crate::cli::now)?;
        Dispatch {
            profile: Profile::Hold,
            schema: &schema,
            facts: &facts,
            attribution: &attribution(&settings_digest),
        }
        .reconcile::<_, Shield>(store, &issuer, &allow)
        .map_err(io::Error::other)?;
    }
    Ok(())
}

/// Propose, gate-check, load, and probe one reviewed kernel shield on this host.
pub(crate) fn apply_shield(
    root: &Path,
    store: &mut AuthorityStore,
    selector: &str,
    clock: impl Fn() -> DateTime<Utc>,
) -> io::Result<Event> {
    let settings = Settings::read(root)?;
    let now = clock();
    let estate = EstateStore::open(root.join("estate"))?;
    settings.refresh_inventory(&estate, now)?;
    reconcile_all(root, &settings, store, &estate)?;
    apply_shield_in(root, &settings, store, &estate, selector, &clock)
}

fn apply_shield_in(
    root: &Path,
    settings: &Settings,
    store: &mut AuthorityStore,
    estate: &EstateStore,
    selector: &str,
    clock: &impl Fn() -> DateTime<Utc>,
) -> io::Result<Event> {
    let entry = select_for_target(selector, KernelShields::kernel_version())
        .ok_or_else(|| invalid(format!("no reviewed shield matches {selector}")))?;
    if shields(root)?.read(entry.id)?.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("shield {} is already active", entry.name),
        ));
    }
    let kernel_release = KernelShields::kernel_release().unwrap_or_else(|_| "unknown".into());
    let now = clock();
    let evidence = json!({
        "rule": SHIELD_RULE, "cve": entry.cve, "shield": entry.id,
        "kernel": kernel_release, "observed": timestamp(now),
    });
    let evidence = sha256(evidence.to_string().as_bytes());
    let id = format!("f-cve-{}", &evidence[7..23]);
    let finding = Document::from_value(
        json!({
            "kind": "finding", "spec": "adf/0.1", "id": id, "class": SHIELD_CLASS,
            "subject": HOST, "assets": [HOST],
            "property": null, "produced_by": SHIELD_RULE, "sources": [SHIELD_SOURCE],
            "observed": timestamp(now), "evidence_ref": evidence,
        }),
        Kind::Finding,
    )
    .map_err(invalid)?;
    Findings::open(root, false)?.submit(&finding, SHIELD_RULE)?;
    let facts = Facts {
        estate,
        receipts: receipts(root),
        session_receipts: session_receipts(root),
        shield_receipts: shield_receipts(root),
        finding: Some((&finding, SHIELD_RULE)),
        rechecks: BTreeMap::from([(id.clone(), Recheck::Holds)]),
    };
    let schema = fact_schema().map_err(invalid)?;
    let settings_digest = sha256(&serde_json::to_vec(settings)?);
    let attribution = attribution(&settings_digest);
    // Read the clock again so the decision timestamp is never behind prior evidence.
    let now = clock();
    let req = shield_request(shield_adapter::LOAD, entry.id, &[&id], now);
    let snapshot = facts.snapshot(now).map_err(invalid)?;
    let record = store.decide(
        &schema,
        PolicyRequest {
            now,
            request: RequestInput::Decoded(&req),
            runtime: facts.runtime(now),
            asking: None,
        },
        &attribution,
        || Ok(snapshot.as_ref()),
        |id| facts.finding(id),
    )?;
    let decision = &record.value()["document"];
    let allow = document_hash(decision).map_err(invalid)?;
    if decision["outcome"] != "allow" {
        return Ok(Event::ShieldHeld {
            shield: entry.name.into(),
            outcome: decision["outcome"].clone(),
            decision: allow,
        });
    }
    let attachment = KernelShields::attachment();
    let at = clock();
    let issuer = shield_issuer(root, store, move || at)?;
    let done = Dispatch {
        profile: Profile::Hold,
        schema: &schema,
        facts: &facts,
        attribution: &attribution,
    }
    .execute(
        store,
        &issuer,
        Request {
            allow: &allow,
            target: HOST,
            undo_of: None,
        },
        &mut Shield,
    )
    .map_err(io::Error::other)?;
    Ok(Event::Shielded {
        shield: entry.name.into(),
        cve: entry.cve.into(),
        attachment,
        turns_off: entry.turns_off.into(),
        advice: attachment.advice().map(Into::into),
        until: done.value()["lease_until"].clone(),
        verified: done.value()["verified"].clone(),
    })
}

/// End a block before its lease, on the word of the person at this host. The
/// person ends it, so no decision is involved and a pause does not stop them.
pub(crate) fn undo(
    root: &Path,
    store: &mut AuthorityStore,
    address: IpAddr,
    person: &str,
    now: DateTime<Utc>,
) -> io::Result<Document> {
    let address = address.to_canonical();
    let InForce {
        decision, resolved, ..
    } = in_force(store)?
        .into_iter()
        .find(|block| block.address == address)
        .ok_or_else(|| invalid(format!("Homefield has no block in force on {address}")))?;
    let mut firewall = firewall(root)?;
    if let RuleUpdate::Mismatch(current) = firewall.release(address, &decision)? {
        return Err(invalid(match current {
            Some(_) => "another rule now blocks this address, so Homefield left it alone",
            None => "the block is already gone, and its record ends with the lease",
        }));
    }
    let observed = firewall.observe_as(resolved.as_deref(), address, now)?;
    store.record_early_end(
        &decision,
        UndoBy::Person(person),
        &fact_schema().map_err(invalid)?,
        EarlyEnd {
            result: ResultKind::Applied,
            executed_at: now,
            recorded_at: now,
            observed: Some(&observed),
        },
    )
}

/// Remove an active kernel shield before its lease ends, on the word of the
/// person at this host.
pub(crate) fn undo_shield(
    root: &Path,
    store: &mut AuthorityStore,
    selector: &str,
    person: &str,
    now: DateTime<Utc>,
) -> io::Result<Document> {
    let normalized = selector.trim().to_ascii_lowercase();
    let ShieldInForce { decision, shield } = shields_in_force(store)?
        .into_iter()
        .find(|active| {
            let matches_exact =
                active.shield == selector || shield_name(&active.shield) == selector;
            let matches_cve = find_shield(&active.shield).is_some_and(|entry| {
                entry.cve.eq_ignore_ascii_case(&normalized) || normalized == "copy-fail"
            });
            matches_exact || matches_cve
        })
        .ok_or_else(|| invalid(format!("Homefield has no shield in force for {selector}")))?;
    let mut backend = shields(root)?;
    if let ShieldUpdate::Mismatch(current) = backend.remove(&shield, &decision)? {
        return Err(invalid(match current {
            Some(_) => "another shield owns this hook, so Homefield left it alone",
            None => "the shield is already gone, and its record ends with the lease",
        }));
    }
    let observed = backend.observe(&shield, now)?;
    store.record_early_end(
        &decision,
        UndoBy::Person(person),
        &fact_schema().map_err(invalid)?,
        EarlyEnd {
            result: ResultKind::Applied,
            executed_at: now,
            recorded_at: now,
            observed: Some(&observed),
        },
    )
}

fn address_issuer(
    root: &Path,
    store: &AuthorityStore,
    address: IpAddr,
    resolved: Option<String>,
) -> io::Result<LocalIssuer<AddressEstate<Firewall>>> {
    Ok(LocalIssuer::new(
        store.estate_key().clone(),
        AddressEstate::new(
            SERVICE.into(),
            BTreeMap::from([(address, resolved)]),
            firewall(root)?,
        ),
        crate::cli::now,
    ))
}

fn session_issuer(
    root: &Path,
    store: &AuthorityStore,
    address: IpAddr,
    which: Which,
    resolved: Option<String>,
) -> LocalIssuer<Sessions> {
    LocalIssuer::new(
        store.estate_key().clone(),
        Sessions {
            service: SERVICE,
            address,
            which,
            resolved,
            receipts: session_receipts(root),
        },
        crate::cli::now,
    )
}

fn shield_issuer(
    root: &Path,
    store: &AuthorityStore,
    clock: impl Fn() -> DateTime<Utc> + Send + Sync + 'static,
) -> io::Result<LocalIssuer<ShieldEstate<KernelShields>>> {
    Ok(LocalIssuer::new(
        store.estate_key().clone(),
        ShieldEstate::new(HOST.into(), all_shield_ids(), shields(root)?),
        clock,
    ))
}

fn attribution(settings_digest: &str) -> Attribution<'_> {
    Attribution {
        agent: AGENT,
        model: "none",
        harness: concat!("homefield ", env!("CARGO_PKG_VERSION")),
        settings_digest,
        tokens: 0,
        seconds: 0,
    }
}

struct InForce {
    decision: String,
    address: IpAddr,
    /// The mapped asset that the gate found behind the address.
    resolved: Option<String>,
}

struct ShieldInForce {
    decision: String,
    shield: String,
}

/// Blocks carried out and not yet ended, with the decision behind each.
fn in_force(store: &mut AuthorityStore) -> io::Result<Vec<InForce>> {
    let carried_out: Vec<String> = store
        .records()
        .iter()
        .map(Document::value)
        .filter(|record| record["event"] == "carried_out")
        .filter_map(|record| record["decision"].as_str())
        .filter(|decision| {
            store
                .lease_status(decision)
                .is_ok_and(|status| status.in_force)
        })
        .map(Into::into)
        .collect();
    let mut blocks = Vec::new();
    for decision in carried_out {
        let (document, _) = store.ledger().dispatch_documents(&decision)?;
        if document["action_type"] == BLOCK
            && let Ok(address) = address_text(&document["target"]).parse()
        {
            let resolved = document["computed"]["target"].as_str().map(Into::into);
            blocks.push(InForce {
                decision,
                address,
                resolved,
            });
        }
    }
    Ok(blocks)
}

/// Shields carried out and not yet ended, with the decision behind each.
fn shields_in_force(store: &mut AuthorityStore) -> io::Result<Vec<ShieldInForce>> {
    let carried_out: Vec<String> = store
        .records()
        .iter()
        .map(Document::value)
        .filter(|record| record["event"] == "carried_out")
        .filter_map(|record| record["decision"].as_str())
        .filter(|decision| {
            store
                .lease_status(decision)
                .is_ok_and(|status| status.in_force)
        })
        .map(Into::into)
        .collect();
    let mut active = Vec::new();
    for decision in carried_out {
        let (document, _) = store.ledger().dispatch_documents(&decision)?;
        if document["action_type"] == shield_adapter::LOAD
            && let Some(shield) = document["arguments"]["shield"].as_str()
        {
            active.push(ShieldInForce {
                decision,
                shield: shield.into(),
            });
        }
    }
    Ok(active)
}

fn address_text(target: &Value) -> &str {
    target
        .as_str()
        .and_then(|target| target.strip_prefix("ip_address:"))
        .unwrap_or_default()
}

fn shield_name(id: &str) -> String {
    id.strip_prefix("shield:").unwrap_or(id).into()
}

fn receipts(root: &Path) -> PathBuf {
    root.join("firewall")
}

fn session_receipts(root: &Path) -> PathBuf {
    root.join("sessions")
}

fn shield_receipts(root: &Path) -> PathBuf {
    root.join("shields")
}

fn shield_receipt_state(root: &Path) -> Option<Vec<(String, u64, Option<SystemTime>)>> {
    let entries = fs::read_dir(shield_receipts(root)).ok()?;
    let mut state = Vec::new();
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        state.push((name, meta.len(), meta.modified().ok()));
    }
    state.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Some(state)
}

fn firewall(root: &Path) -> io::Result<Firewall> {
    Firewall::open(receipts(root), session_receipts(root))
}

fn shields(root: &Path) -> io::Result<KernelShields> {
    KernelShields::open(shield_receipts(root))
}

fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
