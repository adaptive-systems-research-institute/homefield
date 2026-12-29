//! Defend one Linux host. The SSH log is the sensor, a fixed rule raises the
//! finding, the gate decides, and nftables carries the decision out.
//!
//! No model takes part in this path.

mod firewall;
mod local;
mod receipt;
mod sessions;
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
};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    actuation::{
        adapters::address::{AddressEstate, AddressRules, BLOCK, Block, RuleUpdate},
        dispatch::{Dispatch, ExecutionFacts, Profile, Request},
        leases::EarlyEnd,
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
use sessions::{END, End, Sessions};
use ssh_log::Failures;

pub(crate) const SERVICE: &str = "service:ssh";
const SOURCE: &str = "source:ssh-log";
const AGENT: &str = "agent:host-defender";
const SETTINGS: &str = "defend.json";

/// What a rule saw. Each rule is the registered producer of one class.
#[derive(Clone, Copy, PartialEq)]
enum Signal {
    FailedLogins,
    DecoyUsed,
}

impl Signal {
    fn class(self) -> &'static str {
        match self {
            Self::FailedLogins => "auth.bruteforce",
            Self::DecoyUsed => "decoy.credential",
        }
    }

    fn rule(self) -> &'static str {
        match self {
            Self::FailedLogins => "rule:ssh-failed-logins",
            Self::DecoyUsed => "rule:ssh-decoy-login",
        }
    }
}

/// A finding as this pass raised it, with the rule's answer on a second look.
struct Raised {
    signal: Signal,
    finding: Document,
    recheck: Recheck,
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
    /// The decoy that an earlier, interrupted setup left at this path.
    pub(crate) fn planted(root: &Path, path: &Path) -> io::Result<Option<Self>> {
        if !root.join(SETTINGS).exists() {
            return Ok(None);
        }
        let decoy = Settings::read(root)?.decoy;
        Ok(decoy.filter(|decoy| decoy.path == path && path.exists()))
    }

    pub(crate) fn plant(path: PathBuf) -> io::Result<Self> {
        let mut random = [0; 14];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let random: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let (name, password) = random.split_at(4);
        let user = format!("svc-backup-{name}");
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
            asset(SERVICE, "service", 3),
            asset(SOURCE, "source", 1),
            asset("source:local-inventory", "source", 1),
        ];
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
    raised: Option<&'a Raised>,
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
        _: &Value,
        now: DateTime<Utc>,
    ) -> Result<Option<Snapshot>, FormatError> {
        let address = target
            .strip_prefix("ip_address:")
            .and_then(|address| address.parse().ok())
            .ok_or_else(|| unreadable("the target is not an address"))?;
        Firewall::open(self.receipts.clone())
            .and_then(|mut firewall| firewall.observe(address, now))
            .map(Some)
            .map_err(unreadable)
    }

    fn finding(&self, id: &str) -> Option<(&Document, &str)> {
        self.raised
            .filter(|raised| raised.finding.value()["id"] == id)
            .map(|raised| (&raised.finding, raised.signal.rule()))
    }
}

fn unreadable(error: impl ToString) -> FormatError {
    FormatError::new(Some(Kind::Asset), "", Problem::Invalid, error.to_string())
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
    /// A pass may have stopped between the firewall and the ledger.
    recover: bool,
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
            next_end: None,
        })
    }

    /// Read new log lines, act on every address over the threshold and end
    /// the blocks whose lease has run out. The store is open only while there
    /// is work, so the owner's commands can run in between.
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
            estate.import(&self.settings.inventory(now)?.to_string())?;
            self.mapped = Some(now);
        }
        let over = self.failures.over(now);
        let ending = self.next_end.is_some_and(|end| end <= now);
        if over.is_empty() && self.decoyed.is_empty() && !ending && !self.recover {
            return Ok(Vec::new());
        }
        let mut store = open()?;
        if std::mem::take(&mut self.recover)
            && let Err(error) = self.reconcile(&mut store, &estate)
        {
            self.recover = true;
            return Err(error);
        }
        let mut events = self.release(&mut store, now)?;
        let decoyed = self.decoyed.iter().map(|at| (*at, Signal::DecoyUsed));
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
        self.next_end = None;
        for block in in_force(&mut store)? {
            let end = store.lease_status(&block.decision)?.lease_until;
            self.next_end = [self.next_end, end].into_iter().flatten().min();
        }
        Ok(events)
    }

    /// Record a block that reached the firewall before its evidence was
    /// written. Without this it would have no lease and never end.
    fn reconcile(&self, store: &mut AuthorityStore, estate: &EstateStore) -> io::Result<()> {
        let finished: BTreeSet<String> = store
            .records()
            .iter()
            .map(Document::value)
            .filter(|record| record["event"] == "carried_out")
            .filter_map(|record| record["decision"].as_str().map(Into::into))
            .collect();
        let mut unfinished = Vec::new();
        for record in store.records() {
            let decision = &record.value()["document"];
            if record.value()["event"] == "decided"
                && decision["outcome"] == "allow"
                && let Some(action) = [BLOCK, END]
                    .into_iter()
                    .find(|action| decision["action_type"] == *action)
                && decision["shadow"] == false
            {
                let allow = document_hash(decision).map_err(invalid)?;
                if !finished.contains(&allow)
                    && let Ok(address) = address_text(&decision["target"]).parse()
                {
                    let resolved = decision["computed"]["target"].as_str().map(Into::into);
                    unfinished.push((action, allow, address, resolved));
                }
            }
        }
        let settings = sha256(&serde_json::to_vec(&self.settings)?);
        let facts = Facts {
            estate,
            receipts: receipts(&self.root),
            raised: None,
            rechecks: BTreeMap::new(),
        };
        let schema = fact_schema().map_err(invalid)?;
        let attribution = attribution(&settings);
        let dispatch = Dispatch {
            profile: Profile::Respond,
            schema: &schema,
            facts: &facts,
            attribution: &attribution,
        };
        for (action, allow, address, resolved) in unfinished {
            if action == BLOCK {
                let issuer = self.blocker(store, address, resolved)?;
                dispatch.reconcile::<_, Block>(store, &issuer, &allow)
            } else {
                let issuer = self.ender(store, address, resolved);
                dispatch.reconcile::<_, End>(store, &issuer, &allow)
            }
            .map_err(io::Error::other)?;
        }
        Ok(())
    }

    fn blocker(
        &self,
        store: &AuthorityStore,
        address: IpAddr,
        resolved: Option<String>,
    ) -> io::Result<LocalIssuer<AddressEstate<Firewall>>> {
        Ok(LocalIssuer::new(
            store.estate_key().clone(),
            AddressEstate::new(
                SERVICE.into(),
                BTreeMap::from([(address, resolved)]),
                firewall(&self.root)?,
            ),
            crate::cli::now,
        ))
    }

    fn ender(
        &self,
        store: &AuthorityStore,
        address: IpAddr,
        resolved: Option<String>,
    ) -> LocalIssuer<Sessions> {
        LocalIssuer::new(
            store.estate_key().clone(),
            Sessions {
                service: SERVICE,
                address,
                resolved,
                receipts: self.root.join("sessions"),
            },
            crate::cli::now,
        )
    }

    fn release(&self, store: &mut AuthorityStore, now: DateTime<Utc>) -> io::Result<Vec<Event>> {
        let bindings = in_force(store)?
            .into_iter()
            .map(|block| (block.address, block.resolved))
            .collect();
        let mut target = AddressEstate::new(SERVICE.into(), bindings, firewall(&self.root)?);
        let ends = store
            .reconcile_leases(&mut target, &fact_schema().map_err(invalid)?, now)?
            .ends;
        let mut events = Vec::new();
        for end in &ends {
            let end = end.value();
            let decision = end["decision"].as_str().unwrap_or_default();
            let (decision, _) = store.ledger().dispatch_documents(decision)?;
            events.push(Event::Released {
                address: address_text(&decision["target"]).into(),
                result: end["result"].clone(),
            });
        }
        Ok(events)
    }

    /// Block the address first, so that it cannot come back while its
    /// sessions end. Only the decoy shows that whoever holds them is an
    /// intruder. Failed logins can come from someone else behind the address.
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
        let sessions = signal == Signal::DecoyUsed && sessions::open_from(address)?;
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
        if sessions {
            events.push(self.act(store, estate, address, END, &raised, clock())?);
        }
        block
    }

    fn raise(&self, address: IpAddr, signal: Signal, now: DateTime<Utc>) -> io::Result<Raised> {
        let mut evidence = json!({
            "rule": signal.rule(), "address": address, "observed": timestamp(now),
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
            Signal::DecoyUsed => self.decoyed.contains(&address),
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
            raised: Some(raised),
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
            let issuer = self.blocker(store, address, resolved)?;
            let done = dispatch
                .execute(store, &issuer, request, &mut Block)
                .map_err(io::Error::other)?;
            Ok(Event::Blocked {
                address,
                until: done.value()["lease_until"].clone(),
                verified: done.value()["verified"].clone(),
            })
        } else {
            let issuer = self.ender(store, address, resolved);
            let done = dispatch
                .execute(store, &issuer, request, &mut End)
                .map_err(io::Error::other)?;
            Ok(Event::SessionsEnded {
                address,
                verified: done.value()["verified"].clone(),
            })
        }
    }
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
    let InForce { decision, .. } = in_force(store)?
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
    let observed = firewall.observe(address, now)?;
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

fn address_text(target: &Value) -> &str {
    target
        .as_str()
        .and_then(|target| target.strip_prefix("ip_address:"))
        .unwrap_or_default()
}

fn receipts(root: &Path) -> PathBuf {
    root.join("firewall")
}

fn firewall(root: &Path) -> io::Result<Firewall> {
    Firewall::open(receipts(root))
}

fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
