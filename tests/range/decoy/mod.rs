use std::{
    cell::Cell,
    io,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    thread,
    time::Instant,
};

use homefield::{
    actuation::{
        ActuationError,
        dispatch::{Attempt, Dispatch, ExecutionFacts, Profile, Request},
    },
    authority::{broker::LocalIssuer, candidate::WitnessSeed, store::PolicyRequest},
    catalog::{Catalog, Recheck},
    estate::snapshot::Snapshot,
    formats::{FormatError, Kind, Problem, decode_signing_draft},
    gate::facts::{FactSchema, FactType},
    later::l11::{
        CONTACT_CLASS, CONTACT_CLASS_PROPOSAL, CONTACT_PRODUCER,
        actions::{
            CATALOG_PROPOSALS, Change, Content, DecoyEstate, DecoyTarget, Marker, Ownership, PLACE,
            Place, REMOVE, Receipt, Remove, Slot,
        },
    },
    ledger::Attribution,
    sensing::{Collector, ReplayConnector},
};
use serde::{Deserialize, Serialize};

use super::*;

const OWNER: &str = "person:owner";
const WATCH: &str = "source:marker-monitor";
const INVENTORY: &str = "source:inventory";
const MARKER_ID: &str = "service:marker";
const ATTRIBUTION: Attribution<'static> = Attribution {
    agent: "agent:l11-range",
    model: "none",
    harness: "l11-range",
    settings_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    tokens: 0,
    seconds: 0,
};

fn clock() -> DateTime<Utc> {
    DateTime::from_timestamp(DateTime::<Utc>::from(SystemTime::now()).timestamp(), 0).unwrap()
}

fn op(action: &str, subject: &str, now: DateTime<Utc>) -> Document {
    parse_document(
        &json!({
            "kind":"action_request", "spec":"adf/0.1", "action_type":action, "target":subject,
            "arguments":{}, "findings":[], "requested_by":OWNER, "requested":now,
        })
        .to_string(),
    )
    .unwrap()
}

fn at(now: DateTime<Utc>) -> Value {
    let mut export =
        decode_signing_draft(include_str!("../../vectors/later/l11/inventory.yaml")).unwrap();
    export["observed"] = json!(now);
    for asset in export["assets"].as_array_mut().unwrap() {
        asset["confirmed"] = json!(now);
    }
    export
}

fn with_facts(
    export: &Value,
    subject: &str,
    now: DateTime<Utc>,
    ready: bool,
    removable: bool,
    present: bool,
) -> Snapshot {
    let docs = export["assets"].as_array().unwrap().iter().map(|asset| {
        let mut asset = asset.clone();
        if asset["id"] == subject {
            asset["facts"] = json!([
                {"name":"decoy_ready","value":ready,"source":INVENTORY,"confirmed":now,"fresh_for":"2m"},
                {"name":"decoy_removable","value":removable,"source":INVENTORY,"confirmed":now,"fresh_for":"2m"},
                {"name":"decoy_present","value":present,"source":INVENTORY,"confirmed":now,"fresh_for":"2m"}
            ]);
        }
        parse_document(&asset.to_string()).unwrap()
    });
    Snapshot::new(docs).unwrap()
}

#[derive(Deserialize, Serialize)]
struct Workflow {
    visible_marker: Option<String>,
    marker: Marker,
    unrelated: String,
    receipts: BTreeMap<String, Receipt>,
}

impl Workflow {
    fn write(&self, path: &Path) -> io::Result<()> {
        let mut pending = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
        serde_json::to_writer(&mut pending, self)?;
        pending.as_file().sync_all()?;
        pending.persist(path)?;
        fs::File::open(path.parent().unwrap())?.sync_all()
    }

    fn read(path: &Path) -> io::Result<Self> {
        Ok(serde_json::from_reader(fs::File::open(path)?)?)
    }

    fn observed(&self) -> Marker {
        match (&self.marker, &self.visible_marker) {
            (Marker::Placed(placement), Some(text)) if placement.text() == *text => {
                self.marker.clone()
            }
            (_, None) => Marker::Absent,
            _ => Marker::Other,
        }
    }
}

struct LocalSlot<'a> {
    subject: &'a str,
    ownership: &'a Cell<Ownership>,
    exclusion: &'a Cell<bool>,
    store: &'a EstateStore,
    export: &'a Value,
    workflow: &'a Path,
    fail_before_commit: &'a Cell<bool>,
    fail_after_commit: &'a Cell<bool>,
}

impl DecoyTarget for LocalSlot<'_> {
    fn subject(&self) -> &str {
        self.subject
    }

    fn inspect(&self, now: DateTime<Utc>) -> io::Result<Slot> {
        Ok(Slot {
            ownership: self.ownership.get(),
            inventory: self.store.snapshot_at(now)?.map(|(_, snapshot)| snapshot),
            first_party_exclusion_verified: self.exclusion.get(),
            marker: Workflow::read(self.workflow)?.observed(),
        })
    }

    fn update(
        &mut self,
        now: DateTime<Utc>,
        decision: Option<&str>,
        change: impl FnOnce(&Slot) -> io::Result<Change>,
    ) -> io::Result<(Marker, Marker)> {
        // All writers are serialized by the fixture process. Probe children
        // have read-only access and read the committed workflow revision.
        let slot = self.inspect(now)?;
        let next = change(&slot)?;
        let mut workflow = Workflow::read(self.workflow)?;
        match next {
            Change::Keep => return Ok((slot.marker.clone(), slot.marker)),
            Change::Place(placement) => {
                workflow.visible_marker = Some(placement.text());
                workflow.marker = Marker::Placed(placement);
            }
            Change::Remove => {
                workflow.visible_marker = None;
                workflow.marker = Marker::Absent;
            }
        }
        let markers = (slot.marker, workflow.observed());
        if let Some(decision) = decision {
            workflow.receipts.insert(
                decision.into(),
                Receipt {
                    at: now,
                    before: markers.0.clone(),
                    after: markers.1.clone(),
                },
            );
        }
        if self.fail_before_commit.get() {
            return Err(io::Error::other("synthetic local commit failure"));
        }
        workflow.write(self.workflow)?;
        if self.fail_after_commit.get() {
            return Err(io::Error::other("synthetic loss of effect response"));
        }
        Ok(markers)
    }

    fn recover(&mut self, attempt: Attempt<'_>) -> io::Result<Option<Receipt>> {
        Ok(Workflow::read(self.workflow)?
            .receipts
            .remove(attempt.decision))
    }

    fn observe(&self, now: DateTime<Utc>) -> io::Result<Snapshot> {
        let slot = self.inspect(now)?;
        Ok(with_facts(
            self.export,
            self.subject,
            now,
            slot.placement_ready(self.subject, now).is_ok(),
            slot.ownership == Ownership::Owned && matches!(slot.marker, Marker::Placed(_)),
            slot.marker != Marker::Absent,
        ))
    }
}

struct Facts<'a> {
    slot: LocalSlot<'a>,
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
        self.slot
            .observe(now)
            .map(Some)
            .map_err(|error| FormatError {
                kind: Some(Kind::Asset),
                field: String::new(),
                problem: Problem::Invalid,
                message: error.to_string(),
            })
    }
}

fn signed(fixture: &Fixture, value: Value) -> Document {
    let draft = fixture.draft_file("decoy-policy.json", value);
    parse_document(&fs::read_to_string(fixture.sign(&fixture.owner, OWNER, &draft)).unwrap())
        .unwrap()
}

fn install_policy(
    fixture: &Fixture,
    schema: &FactSchema,
    export: &Value,
    now: DateTime<Utc>,
) -> (AuthorityStore, LedgerKey) {
    success(fixture.install(&fixture.owner));
    let signers = fixture.sign_draft("signers");
    success(fixture.use_install("bootstrap", &[signers.as_os_str()]));
    let defaults = fixture.sign_draft("defaults");
    success(fixture.use_install("activate", &[defaults.as_os_str()]));
    let key =
        LedgerKey::from_openssh(&fs::read_to_string(fixture.root.join("ledger.pub")).unwrap())
            .unwrap();
    let mut store = AuthorityStore::open(
        &fixture.root,
        OWNER,
        [],
        &key,
        ssh_key::PrivateKey::read_openssh_file(fixture.root.join("ledger")).unwrap(),
    )
    .unwrap();
    let mut declarations: Vec<Value> = serde_yaml_ng::from_str(CATALOG_PROPOSALS).unwrap();
    for declaration in &mut declarations {
        declaration["lock"] = json!("A1");
    }
    let requests = [op(PLACE, MARKER_ID, now), op(REMOVE, MARKER_ID, now)];
    let snapshots = [
        with_facts(export, MARKER_ID, now, true, false, false),
        with_facts(export, MARKER_ID, now, false, true, true),
    ];
    let rechecks = BTreeMap::new();
    let witnesses = [0, 1].map(|i| WitnessSeed {
        id: requests[i].value()["action_type"].as_str().unwrap(),
        request: &requests[i],
        estate: Some(&snapshots[i]),
        findings: &[],
        rechecks: &rechecks,
    });
    for value in declarations
        .into_iter()
        .chain([decode_signing_draft(CONTACT_CLASS_PROPOSAL).unwrap()])
    {
        let version = signed(fixture, value);
        store
            .activate_version(schema, &version, now, &witnesses)
            .unwrap();
    }
    (store, key)
}

fn decide(
    store: &mut AuthorityStore,
    schema: &FactSchema,
    facts: &Facts<'_>,
    request: &Document,
    now: DateTime<Utc>,
    asking: Option<&str>,
) -> Document {
    let snapshot = facts.snapshot(now).unwrap().unwrap();
    store
        .decide(
            schema,
            PolicyRequest {
                now,
                request: RequestInput::Decoded(request.value()),
                runtime: facts.runtime(now),
                asking,
            },
            &ATTRIBUTION,
            || Ok(Some(&snapshot)),
            |_| None,
        )
        .unwrap()
}

fn decision(record: &Document) -> &Value {
    &record.value()["document"]
}

fn hash(record: &Document) -> &str {
    record.value()["decision"].as_str().unwrap()
}

fn approved(
    fixture: &Fixture,
    store: &mut AuthorityStore,
    schema: &FactSchema,
    facts: &Facts<'_>,
    action: &str,
    now: DateTime<Utc>,
) -> Document {
    let request = op(action, MARKER_ID, now);
    let asked = decide(store, schema, facts, &request, now, None);
    assert_eq!(
        decision(&asked)["outcome"],
        "require_approval",
        "{}",
        decision(&asked)
    );
    let answer = signed(
        fixture,
        json!({
            "kind":"approval", "spec":"adf/0.1", "approver":OWNER, "answer":"approve",
            "decided":now, "decision":hash(&asked), "request_hash":decision(&asked)["request_hash"],
        }),
    );
    store.answer(&answer, now).unwrap();
    let allow = decide(store, schema, facts, &request, now, Some(hash(&asked)));
    assert_eq!(decision(&allow)["outcome"], "allow");
    assert_ne!(decision(&asked)["id"], decision(&allow)["id"]);
    allow
}

// The child resolves the same path on every request for the synthetic record.
// Only its local read can generate the digest fed to the contact observation.
#[test]
fn workflow_probe() {
    let Some(path) = std::env::var_os("HOMEFIELD_L11_WORKFLOW") else {
        return;
    };
    let workflow = Workflow::read(Path::new(&path)).unwrap();
    if let Some(marker) = workflow.visible_marker {
        println!("HF_L11_PROBE {}", sha256(marker.as_bytes()));
    } else {
        println!("HF_L11_PROBE absent");
    }
}

fn probe(path: &Path) -> String {
    let output = success(
        Command::new(std::env::args_os().next().unwrap())
            .args(["--exact", "l11_range::workflow_probe", "--nocapture"])
            .env("HOMEFIELD_L11_WORKFLOW", path)
            .output()
            .unwrap(),
    );
    String::from_utf8(output)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("HF_L11_PROBE "))
        .expect("workflow probe response")
        .to_owned()
}

fn assert_contact(store: &AuthorityStore, export: Value, evidence: &str, now: DateTime<Utc>) {
    let stream = ReplayConnector::from_stream(
        &json!([
            {"at":now, "source":INVENTORY, "export":export},
            {"at":now, "source":WATCH, "export":{
                "observed": now, "events":[{"activity":{"kind":"decoy_contact","asset":MARKER_ID},
                "observed":now,"evidence":evidence}]
            }},
        ])
        .to_string(),
    )
    .unwrap();
    let observation = Collector::new(INVENTORY.into(), [WATCH.into()].into(), BTreeMap::new())
        .unwrap()
        .watch_owned_decoys([(MARKER_ID.into(), WATCH.into())].into())
        .unwrap()
        .poll(&stream, now)
        .unwrap();
    let class = store
        .version(Kind::FindingClass, CONTACT_CLASS)
        .unwrap()
        .clone();
    let catalog = Catalog::from_authenticated([class]).unwrap();
    let findings = observation.findings(&catalog).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].value()["class"], CONTACT_CLASS);
    assert_eq!(findings[0].value()["produced_by"], CONTACT_PRODUCER);
    assert_eq!(findings[0].value()["subject"], MARKER_ID);
    assert_eq!(findings[0].value()["evidence_ref"], evidence);
}

fn run(real_clock: bool) {
    let fixture = Fixture::new();
    let instant = Arc::new(AtomicI64::new(clock().timestamp() + 1));
    let now = {
        let instant = Arc::clone(&instant);
        move || {
            if real_clock {
                clock()
            } else {
                DateTime::from_timestamp(instant.load(Ordering::Relaxed), 0).unwrap()
            }
        }
    };
    let advance = |deadline: DateTime<Utc>| {
        if real_clock {
            let started = Instant::now();
            while clock() < deadline {
                assert!(started.elapsed().as_secs() < 50);
                thread::sleep(std::time::Duration::from_millis(100));
            }
        } else {
            instant.store(deadline.timestamp(), Ordering::Relaxed);
        }
        now()
    };
    let labels =
        decode_signing_draft(include_str!("../../vectors/later/l11/actions.yaml")).unwrap();
    assert_eq!(labels["owned"], MARKER_ID);
    let initial = now();
    let mut export = at(initial);
    for key in ["unknown", "disputed", "third_party", "unregistered"] {
        let mut asset = export["assets"][0].clone();
        asset["id"] = labels[key].clone();
        asset["decoy"] = json!(false);
        export["assets"].as_array_mut().unwrap().push(asset);
    }
    let inventory = EstateStore::open(fixture.directory.path().join("inventory")).unwrap();
    let mut incomplete = export.clone();
    incomplete["assets"][0]["decoy"] = json!(false);
    inventory.import(&incomplete.to_string()).unwrap();
    assert_eq!(
        inventory.import(&export.to_string()).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );

    let workflow = fixture.directory.path().join("workflow.json");
    Workflow {
        visible_marker: None,
        marker: Marker::Absent,
        unrelated: "baseline".into(),
        receipts: BTreeMap::new(),
    }
    .write(&workflow)
    .unwrap();
    let ownership = Cell::new(Ownership::Owned);
    let writer_ownership = Cell::new(Ownership::Owned);
    let unverified = Cell::new(Ownership::Unknown);
    let exclusion = Cell::new(true);
    let fail_before_commit = Cell::new(false);
    let fail_after_commit = Cell::new(false);
    let slot = |subject, owner| LocalSlot {
        subject,
        ownership: owner,
        exclusion: &exclusion,
        store: &inventory,
        export: &export,
        workflow: &workflow,
        fail_before_commit: &fail_before_commit,
        fail_after_commit: &fail_after_commit,
    };
    let estate = || {
        DecoyEstate::new(
            slot(MARKER_ID, &writer_ownership),
            Content::SyntheticCredential,
        )
    };
    let facts = Facts {
        slot: slot(MARKER_ID, &ownership),
        rechecks: BTreeMap::new(),
    };
    let schema = FactSchema::new([
        ("decoy_ready", FactType::Bool),
        ("decoy_removable", FactType::Bool),
        ("decoy_present", FactType::Bool),
        ("management_internet_reachable", FactType::Bool),
    ])
    .unwrap();
    let (mut store, key) = install_policy(&fixture, &schema, &export, initial);
    let dispatch = |profile| Dispatch {
        profile,
        schema: &schema,
        facts: &facts,
        attribution: &ATTRIBUTION,
    };
    let issuer = LocalIssuer::new(key.clone(), estate(), now.clone());

    let unregistered = decide(
        &mut store,
        &schema,
        &facts,
        &op(PLACE, MARKER_ID, now()),
        now(),
        None,
    );
    assert_eq!(decision(&unregistered)["outcome"], "refuse");
    assert!(estate().plan_placement(now()).is_err());
    assert_eq!(probe(&workflow), "absent");
    println!("HF_L11 incomplete registration withheld exposure");

    let registered_at = advance(initial + Duration::seconds(1));
    let mut committed = export.clone();
    committed["observed"] = json!(registered_at);
    inventory.import(&committed.to_string()).unwrap();
    let map = inventory.snapshot(registered_at).unwrap().unwrap();
    assert!(map.asset(MARKER_ID, registered_at).unwrap().is_decoy());
    assert!(
        !map.routine_assets(registered_at)
            .any(|asset| asset.id() == MARKER_ID)
    );
    assert!(
        map.routine_assets(registered_at)
            .any(|asset| asset.id() == "service:business")
    );
    for (name, status) in [
        ("unknown", Ownership::Unknown),
        ("disputed", Ownership::Disputed),
        ("third_party", Ownership::ThirdParty),
        ("unregistered", Ownership::Owned),
    ] {
        let target = labels[name].as_str().unwrap();
        unverified.set(status);
        let rejected_facts = Facts {
            slot: slot(target, &unverified),
            rechecks: BTreeMap::new(),
        };
        let rejected = decide(
            &mut store,
            &schema,
            &rejected_facts,
            &op(PLACE, target, now()),
            now(),
            None,
        );
        assert_eq!(decision(&rejected)["outcome"], "refuse", "{target}");
        assert!(
            DecoyEstate::new(slot(target, &unverified), Content::PassiveText)
                .plan_placement(now())
                .is_err()
        );
    }
    exclusion.set(false);
    assert!(estate().plan_placement(now()).is_err());
    let skipped = decide(
        &mut store,
        &schema,
        &facts,
        &op(PLACE, MARKER_ID, now()),
        now(),
        None,
    );
    assert_eq!(decision(&skipped)["outcome"], "refuse");
    exclusion.set(true);
    estate().plan_placement(now()).unwrap();

    let allow = approved(&fixture, &mut store, &schema, &facts, PLACE, now());
    let id = hash(&allow).to_owned();
    let use_allow = |allow| Request {
        allow,
        target: MARKER_ID,
        undo_of: None,
    };
    assert_eq!(
        dispatch(Profile::Respond).execute(
            &mut store,
            &issuer,
            use_allow(&id),
            &mut Place::default()
        ),
        Err(ActuationError::Unauthorized)
    );
    writer_ownership.set(Ownership::ThirdParty);
    assert_eq!(
        dispatch(Profile::RespondWithDeceive).execute(
            &mut store,
            &issuer,
            use_allow(&id),
            &mut Place::default()
        ),
        Err(ActuationError::EffectFailed)
    );
    assert_eq!(probe(&workflow), "absent");
    assert!(store.lease_status(&id).is_err());
    writer_ownership.set(Ownership::Owned);

    let allow = approved(&fixture, &mut store, &schema, &facts, PLACE, now());
    let id = hash(&allow).to_owned();
    fail_before_commit.set(true);
    assert_eq!(
        dispatch(Profile::RespondWithDeceive).execute(
            &mut store,
            &issuer,
            use_allow(&id),
            &mut Place::default()
        ),
        Err(ActuationError::EffectFailed)
    );
    fail_before_commit.set(false);
    assert_eq!(probe(&workflow), "absent");
    assert!(map.asset(MARKER_ID, registered_at).unwrap().is_decoy());
    assert!(Workflow::read(&workflow).unwrap().receipts.is_empty());
    assert!(store.lease_status(&id).is_err());
    println!("HF_L11 ownership and effect failure refused");

    let execute = |store: &mut AuthorityStore, id, adapter: &mut Place| {
        dispatch(Profile::RespondWithDeceive)
            .execute(store, &issuer, use_allow(id), adapter)
            .unwrap()
    };
    let allow = approved(&fixture, &mut store, &schema, &facts, PLACE, now());
    let first = hash(&allow).to_owned();
    fail_after_commit.set(true);
    let live_dispatch = dispatch(Profile::RespondWithDeceive);
    assert_eq!(
        live_dispatch.execute(
            &mut store,
            &issuer,
            use_allow(&first),
            &mut Place::default()
        ),
        Err(ActuationError::EffectFailed),
    );
    fail_after_commit.set(false);
    let execution = live_dispatch
        .reconcile::<_, Place>(&mut store, &issuer, &first)
        .unwrap()
        .expect("recover the committed effect from its receipt");
    assert_eq!(execution.value()["verified"], true, "{execution:?}");
    let end_at = store.lease_status(&first).unwrap().lease_until.unwrap();
    let observed = probe(&workflow);
    assert!(observed.starts_with("sha256:"));
    assert_contact(&store, committed, &observed, now());
    let mut human = Workflow::read(&workflow).unwrap();
    human.unrelated = "operator edit after placement".into();
    human.write(&workflow).unwrap();
    println!("HF_L11 expiry pending at {end_at}");
    let ended = store
        .reconcile_leases(&mut estate(), &schema, advance(end_at))
        .unwrap();
    assert_eq!(ended.ends.len(), 1);
    assert_eq!(ended.ends[0].value()["decision"], first);
    assert_eq!(ended.ends[0].value()["verified"], true, "{:?}", ended.ends);
    assert_eq!(probe(&workflow), "absent");
    assert_eq!(
        Workflow::read(&workflow).unwrap().unrelated,
        human.unrelated
    );
    println!("HF_L11 expired and removed");

    let allow = approved(&fixture, &mut store, &schema, &facts, PLACE, now());
    let second = hash(&allow).to_owned();
    execute(&mut store, &second, &mut Place::default());
    let former = store.lease_status(&second).unwrap().lease_until.unwrap();
    assert!(
        store
            .confirm_lease(&second, "person:unknown", now())
            .is_err()
    );
    assert_eq!(
        store.confirm_lease(&second, OWNER, now()).unwrap().value()["event"],
        "confirmed"
    );
    let present = probe(&workflow);
    assert_ne!(
        observed, present,
        "activations have distinct marker evidence"
    );
    assert!(
        store
            .reconcile_leases(&mut estate(), &schema, advance(former))
            .unwrap()
            .ends
            .is_empty()
    );
    assert_eq!(probe(&workflow), present);

    let removal = approved(&fixture, &mut store, &schema, &facts, REMOVE, now());
    assert!(decision(&removal)["lease"].is_null());
    let removed_id = hash(&removal).to_owned();
    let removed = dispatch(Profile::RespondWithDeceive)
        .execute(
            &mut store,
            &issuer,
            use_allow(&removed_id),
            &mut Remove::default(),
        )
        .unwrap();
    assert_eq!(removed.value()["verified"], true, "{removed:?}");
    assert!(removed.value()["undo"].is_null());
    assert!(!store.lease_status(&second).unwrap().in_force);
    assert!(
        store
            .lease_status(&removed_id)
            .unwrap()
            .lease_until
            .is_none()
    );
    assert!(
        store
            .reconcile_leases(
                &mut estate(),
                &schema,
                advance(former + Duration::seconds(1))
            )
            .unwrap()
            .ends
            .is_empty()
    );
    assert_eq!(probe(&workflow), "absent");
    println!("HF_L11 confirmed then independently removed");

    if !real_clock {
        let allow = approved(&fixture, &mut store, &schema, &facts, PLACE, now());
        let replaced = hash(&allow).to_owned();
        let passive = LocalIssuer::new(
            key,
            DecoyEstate::new(slot(MARKER_ID, &writer_ownership), Content::PassiveText),
            now.clone(),
        );
        dispatch(Profile::RespondWithDeceive)
            .execute(
                &mut store,
                &passive,
                use_allow(&replaced),
                &mut Place::default(),
            )
            .unwrap();
        assert!(
            Workflow::read(&workflow)
                .unwrap()
                .visible_marker
                .unwrap()
                .starts_with("Synthetic service inventory marker\n")
        );
        let mut human = Workflow::read(&workflow).unwrap();
        human.visible_marker = Some("operator replacement".into());
        human.write(&workflow).unwrap();
        let expected = probe(&workflow);
        let expiry = store.lease_status(&replaced).unwrap().lease_until.unwrap();
        let left = store
            .reconcile_leases(&mut estate(), &schema, advance(expiry))
            .unwrap();
        assert_eq!(left.ends[0].value()["result"], "left");
        assert_eq!(probe(&workflow), expected);
    }

    let live = store
        .records()
        .iter()
        .filter(|record| record.value()["event"] == "decided")
        .map(|record| decision(record)["id"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(live.len() >= 12);
    assert_eq!(
        live.iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        live.len()
    );
}

#[test]
fn decoy_lifecycle() {
    run(false);
}

#[test]
#[ignore = "requires the private disconnected range controller"]
fn range_decoy_lifecycle() {
    assert!(in_qualification_payload());
    run(true);
}
