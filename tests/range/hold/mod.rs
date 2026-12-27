use std::{cell::Cell, io, thread, time::Instant};

use homefield::{
    actuation::{
        ActuationError, Adapter,
        dispatch::{Dispatch, ExecutionFacts, Profile, Request},
        host::{HostEstate, HostTarget, Isolate, Release, WORKLOAD_ACCESS},
    },
    authority::{
        broker::LocalIssuer,
        candidate::{WitnessFinding, WitnessSeed},
        canonical::request_hash,
        store::{GrantSubmission, PolicyRequest},
    },
    catalog::Recheck,
    estate::snapshot::Snapshot,
    formats::{FormatError, Kind, Problem},
    gate::facts::{FactSchema, FactType},
    ledger::Attribution,
};

use super::*;

mod qualification;
mod service;
use service::{Service, read_config};

const WORKSTATION: &str = "host:workstation";
const CRITICAL: &str = "host:critical";
const DEPENDENT: &str = "service:dependent";
const ISOLATE: &str = Isolate::ACTION_TYPE;
const RELEASE: &str = Release::ACTION_TYPE;
const OWNER: &str = "person:owner";
const ATTRIBUTION: Attribution<'static> = Attribution {
    agent: "agent:hold-range",
    model: "none",
    harness: "hold-range",
    settings_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    tokens: 0,
    seconds: 0,
};

fn clock() -> DateTime<Utc> {
    DateTime::from_timestamp(DateTime::<Utc>::from(SystemTime::now()).timestamp(), 0).unwrap()
}

#[derive(Clone, Copy)]
enum Evidence {
    Mechanical,
    Corroborated,
    Single,
}

struct Facts<'a> {
    target: &'static str,
    criticality: u8,
    dependent: Option<u8>,
    supported: bool,
    findings: Vec<Document>,
    rechecks: BTreeMap<String, Recheck>,
    probes: Option<(&'a Service, &'a Service)>,
}

impl Facts<'_> {
    fn new(target: &'static str, criticality: u8, evidence: Evidence) -> Self {
        let finding = |id, class, producer, source| {
            parsed(&json!({
                "kind": "finding", "spec": "adf/0.1", "id": id, "class": class, "subject": target,
                "assets": [], "property": null, "produced_by": producer, "sources": [source],
                "observed": clock(), "evidence_ref":
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            }))
        };
        let mut rechecks = BTreeMap::new();
        let findings = match evidence {
            Evidence::Mechanical => {
                rechecks.insert("known-hash".into(), Recheck::Holds);
                vec![finding(
                    "known-hash",
                    "malware.known_hash",
                    "check:known-bad-hash",
                    "source:edr",
                )]
            }
            Evidence::Single | Evidence::Corroborated => {
                let mut findings = vec![finding(
                    "edr",
                    "host.intrusion",
                    "rule:edr-behavior",
                    "source:edr",
                )];
                if matches!(evidence, Evidence::Corroborated) {
                    findings.push(finding(
                        "proxy",
                        "host.intrusion",
                        "agent:proxy-reader",
                        "source:proxy",
                    ));
                }
                findings
            }
        };
        Self {
            target,
            criticality,
            dependent: None,
            supported: true,
            findings,
            rechecks,
            probes: None,
        }
    }

    fn request(&self, action: &str, now: DateTime<Utc>) -> Document {
        let findings: Vec<_> = self.findings.iter().map(|doc| &doc.value()["id"]).collect();
        parsed(&json!({
            "kind":"action_request", "spec":"adf/0.1", "action_type":action, "target":self.target,
            "arguments":{}, "findings":findings, "requested_by":OWNER, "requested":now,
        }))
    }

    fn observed(&self, now: DateTime<Utc>) -> io::Result<Snapshot> {
        let fact = |name, value| {
            json!({
                "name":name, "value":value, "source":"source:edr", "confirmed":now, "fresh_for":"24h",
            })
        };
        let (isolated, reconnected) = if let Some((management, workload)) = self.probes {
            let management = management.probe()? == "management";
            let workload = workload.probe()?;
            (
                management && workload == "denied",
                management && workload == "workload",
            )
        } else {
            (false, true)
        };
        let asset = |id, kind, criticality, depends_on: Value, dependents: Value, facts: Value| {
            parsed(&json!({
                "kind":"asset", "spec":"adf/0.1", "id":id, "type":kind, "owner":OWNER,
                "criticality":criticality, "depends_on":depends_on, "dependents":dependents,
                "reachable_by":[], "tags":[], "shared_writable":false, "source":"source:edr",
                "confirmed":now, "fresh_for":"24h", "facts":facts,
            }))
        };
        let host_type = if self.target == CRITICAL {
            "server"
        } else {
            "workstation"
        };
        let mut assets = vec![
            asset(
                self.target,
                host_type,
                self.criticality,
                json!([]),
                if self.dependent.is_some() {
                    json!([DEPENDENT])
                } else {
                    json!([])
                },
                json!([
                    fact("isolation_supported", self.supported),
                    fact("isolated", isolated),
                    fact("reconnected", reconnected)
                ]),
            ),
            asset("source:edr", "source", 0, json!([]), json!([]), json!([])),
            asset("source:proxy", "source", 0, json!([]), json!([]), json!([])),
        ];
        if let Some(criticality) = self.dependent {
            assets.push(asset(
                DEPENDENT,
                "service",
                criticality,
                json!([self.target]),
                json!([]),
                json!([]),
            ));
        }
        Snapshot::new(assets).map_err(io::Error::other)
    }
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
        self.observed(now).map(Some).map_err(|error| FormatError {
            kind: Some(Kind::Asset),
            field: String::new(),
            problem: Problem::Invalid,
            message: error.to_string(),
        })
    }

    fn finding(&self, id: &str) -> Option<(&Document, &str)> {
        self.findings
            .iter()
            .find(|doc| doc.value()["id"] == id)
            .map(|doc| (doc, doc.value()["produced_by"].as_str().unwrap()))
    }
}

fn signed(fixture: &Fixture, value: Value) -> Document {
    let draft = fixture.draft_file("host-policy.json", value);
    parsed(&documents(&fixture.sign(&fixture.owner, OWNER, &draft)))
}

fn seed_findings<'a>(facts: &'a Facts<'_>) -> Vec<WitnessFinding<'a>> {
    facts
        .findings
        .iter()
        .map(|doc| WitnessFinding {
            document: doc,
            authenticated_producer: doc.value()["produced_by"].as_str().unwrap(),
        })
        .collect()
}

fn host_witnesses<'a>(
    facts: &'a Facts<'_>,
    snapshot: &'a Snapshot,
    findings: &'a [WitnessFinding<'a>],
    requests: &'a [Document; 2],
) -> [WitnessSeed<'a>; 2] {
    requests.each_ref().map(|request| WitnessSeed {
        id: request.value()["action_type"].as_str().unwrap(),
        request,
        estate: Some(snapshot),
        findings,
        rechecks: &facts.rechecks,
    })
}

fn schema() -> FactSchema {
    // Include the installed read-only catalog's facts when activating host policy.
    FactSchema::new([
        ("management_internet_reachable", FactType::Bool),
        ("isolation_supported", FactType::Bool),
        ("isolated", FactType::Bool),
        ("reconnected", FactType::Bool),
    ])
    .unwrap()
}

fn install(fixture: &Fixture, schema: &FactSchema, type_lock: bool) -> (AuthorityStore, LedgerKey) {
    install_catalog(fixture, schema, |isolate| {
        if type_lock {
            isolate["lock"] = json!("A2");
        }
    })
}

fn install_catalog(
    fixture: &Fixture,
    schema: &FactSchema,
    configure_isolate: impl FnOnce(&mut Value),
) -> (AuthorityStore, LedgerKey) {
    success(fixture.install(&fixture.owner));
    let signers = fixture.sign_draft("signers");
    success(fixture.use_install("bootstrap", &[signers.as_os_str()]));
    let defaults = fixture.sign_draft("defaults");
    success(fixture.use_install("activate", &[defaults.as_os_str()]));
    let key =
        LedgerKey::from_openssh(&fs::read_to_string(fixture.root.join("ledger.pub")).unwrap())
            .unwrap();
    let mut store = reopen(fixture, &key);
    let facts = Facts::new(WORKSTATION, 1, Evidence::Single);
    let now = clock();
    let snapshot = facts.observed(now).unwrap();
    let mut catalog: Vec<Value> = serde_yaml_ng::from_str(include_str!("catalog.yaml")).unwrap();
    configure_isolate(catalog.iter_mut().find(|doc| doc["id"] == ISOLATE).unwrap());
    let findings = seed_findings(&facts);
    let requests = [ISOLATE, RELEASE].map(|action| facts.request(action, now));
    let witnesses = host_witnesses(&facts, &snapshot, &findings, &requests);
    for entry in catalog {
        let document = signed(fixture, entry);
        store
            .activate_version(schema, &document, now, &witnesses)
            .unwrap();
    }
    (store, key)
}

fn reopen(fixture: &Fixture, key: &LedgerKey) -> AuthorityStore {
    AuthorityStore::open(
        &fixture.root,
        OWNER,
        [],
        key,
        ssh_key::PrivateKey::read_openssh_file(fixture.root.join("ledger")).unwrap(),
    )
    .unwrap()
}

fn decide(
    store: &mut AuthorityStore,
    schema: &FactSchema,
    facts: &Facts<'_>,
    action: &str,
    asking: Option<&str>,
) -> Document {
    let now = clock();
    let request = facts.request(action, now);
    let snapshot = facts.observed(now).unwrap();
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
            |id| facts.finding(id),
        )
        .unwrap()
}

fn grant(
    fixture: &Fixture,
    store: &mut AuthorityStore,
    schema: &FactSchema,
    facts: &Facts<'_>,
    high: bool,
) {
    let now = clock();
    let mut value = json!({
        "kind":"grant", "spec":"adf/0.1", "id":if high { "explicit-high" } else { "band-omitted" },
        "state":"proposed", "signers":[OWNER], "signatures":[], "expires":now + Duration::hours(2),
        "scope": format!("resource.id == \"{}\"", facts.target), "action_types":[ISOLATE], "level":"A3",
    });
    if high {
        value["highest_band"] = json!("high");
    }
    let requests = [ISOLATE, RELEASE].map(|action| facts.request(action, now));
    let snapshot = facts.observed(now).unwrap();
    let findings = seed_findings(facts);
    let seeds = host_witnesses(facts, &snapshot, &findings, &requests);
    assert!(matches!(
        store
            .submit_grant(
                schema,
                &signed(fixture, value),
                high.then_some("The synthetic workload may be unavailable for an hour."),
                now,
                &seeds
            )
            .unwrap(),
        GrantSubmission::Activated(_)
    ));
}

fn decision(record: &Document) -> &Value {
    &record.value()["document"]
}

fn hash(record: &Document) -> &str {
    record.value()["decision"].as_str().unwrap()
}

fn expect(record: &Document, expected: (&str, &str, &str, &str), reach: (u8, u8)) {
    let (strength, band, level, outcome) = expected;
    let decision = decision(record);
    assert_eq!(decision["computed"]["strength"], strength, "{decision}");
    assert_eq!(decision["computed"]["band"], band, "{decision}");
    assert_eq!(decision["autonomy"], level, "{decision}");
    assert_eq!(decision["outcome"], outcome, "{decision}");
    assert_eq!(decision["lease"], "1h");
    assert_eq!(
        decision["computed"]["reach"],
        json!({"count":reach.0,"highest_criticality":reach.1})
    );
}

#[test]
fn signed_host_policy() {
    let fixture = Fixture::new();
    let schema = schema();
    let (mut store, _) = install(&fixture, &schema, false);
    let targets = [
        (Evidence::Mechanical, ("mechanical", "low", "A3", "allow")),
        (
            Evidence::Corroborated,
            ("corroborated", "moderate", "A2", "allow"),
        ),
        (
            Evidence::Single,
            ("single", "moderate", "A1", "require_approval"),
        ),
    ];
    for (evidence, expected) in targets {
        let facts = Facts::new(WORKSTATION, 1, evidence);
        expect(
            &decide(&mut store, &schema, &facts, ISOLATE, None),
            expected,
            (1, 1),
        );
    }
    let mut facts = Facts::new(WORKSTATION, 1, Evidence::Mechanical);
    facts.dependent = Some(3);
    expect(
        &decide(&mut store, &schema, &facts, ISOLATE, None),
        ("mechanical", "high", "A1", "require_approval"),
        (2, 3),
    );
    facts.dependent = None;
    facts.supported = false;
    assert_eq!(
        decision(&decide(&mut store, &schema, &facts, ISOLATE, None))["refusal"],
        "precondition"
    );

    let critical = Facts::new(CRITICAL, 3, Evidence::Corroborated);
    let check = |store: &mut AuthorityStore, level, outcome| {
        expect(
            &decide(store, &schema, &critical, ISOLATE, None),
            ("corroborated", "high", level, outcome),
            (1, 3),
        );
    };
    check(&mut store, "A1", "require_approval");
    grant(&fixture, &mut store, &schema, &critical, false);
    check(&mut store, "A1", "require_approval");
    grant(&fixture, &mut store, &schema, &critical, true);
    check(&mut store, "A3", "allow");

    let critical_scope = format!("resource.id == \"{CRITICAL}\"");
    store
        .restrict(
            "site-cap",
            json!({"lock": {"id":"site-cap","highest":"A2","scope":critical_scope}}),
            OWNER,
            clock(),
        )
        .unwrap();
    check(&mut store, "A2", "allow");
    store
        .restrict(
            "protected-host",
            json!({"protected":critical_scope}),
            OWNER,
            clock(),
        )
        .unwrap();
    check(&mut store, "A1", "require_approval");

    let locked = Fixture::new();
    let (mut store, _) = install(&locked, &schema, true);
    let facts = Facts::new(WORKSTATION, 1, Evidence::Mechanical);
    expect(
        &decide(&mut store, &schema, &facts, ISOLATE, None),
        ("mechanical", "low", "A2", "allow"),
        (1, 1),
    );
}

struct Writer<'a, 'b> {
    facts: &'a Facts<'b>,
    config: &'a Path,
    control_calls: &'a Cell<u32>,
    release_fallback_armed: bool,
    readable: bool,
}

fn write_config(path: &Path, config: &Value) -> io::Result<()> {
    let mut pending = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    serde_json::to_writer(&mut pending, config)?;
    pending.persist(path)?;
    Ok(())
}

impl HostTarget for Writer<'_, '_> {
    fn subject(&self) -> &str {
        self.facts.target
    }

    fn releases_without_homefield(&self) -> bool {
        self.release_fallback_armed
    }

    fn workload_access(&mut self) -> io::Result<bool> {
        if !self.readable {
            return Err(io::Error::other("isolation control unavailable"));
        }
        read_config(self.config)?[WORKLOAD_ACCESS]
            .as_bool()
            .ok_or_else(|| io::Error::other("invalid workload access"))
    }

    fn compare_and_set_workload(&mut self, expected: bool, replacement: bool) -> io::Result<bool> {
        // Both dispatch and expiry hold the authority store writer lock.
        // The two child processes only read. Fixture edits run between calls.
        let mut config = read_config(self.config)?;
        let before = config[WORKLOAD_ACCESS]
            .as_bool()
            .ok_or_else(|| io::Error::other("invalid workload access"))?;
        self.control_calls.set(self.control_calls.get() + 1);
        if before == expected {
            config[WORKLOAD_ACCESS] = json!(replacement);
            write_config(self.config, &config)?;
        }
        Ok(before)
    }

    fn observe(&mut self, now: DateTime<Utc>) -> io::Result<Snapshot> {
        self.facts.observed(now)
    }
}

fn approve(
    fixture: &Fixture,
    store: &mut AuthorityStore,
    schema: &FactSchema,
    facts: &Facts<'_>,
    action: &str,
    asked: &Document,
) -> Document {
    let asked_decision = decision(asked);
    assert_eq!(asked_decision["outcome"], "require_approval");
    assert_eq!(asked_decision["autonomy"], "A1");
    assert_eq!(asked_decision["action_type"], action);
    assert_eq!(asked_decision["target"], facts.target);
    assert_eq!(asked_decision["arguments"], json!({}));
    assert_eq!(
        asked_decision["request_hash"],
        request_hash(asked_decision).unwrap()
    );
    assert_eq!(asked_decision["approval"]["approvers"], json!([OWNER]));
    let now = clock();
    let answer = signed(
        fixture,
        json!({
            "kind":"approval", "spec":"adf/0.1", "approver":OWNER, "answer":"approve",
            "decided":now, "decision":hash(asked), "request_hash":asked_decision["request_hash"],
        }),
    );
    store.answer(&answer, now).unwrap();
    let allowed = decide(store, schema, facts, action, Some(hash(asked)));
    assert_eq!(decision(&allowed)["outcome"], "allow");
    assert_eq!(
        decision(&allowed)["approvals"],
        json!([document_hash(answer.value()).unwrap()])
    );
    allowed
}

fn assert_paths(management: &Service, workload: &Service, expected: &str) {
    assert_eq!(management.probe().unwrap(), "management");
    assert_eq!(workload.probe().unwrap(), expected);
}

fn range_case(
    fixture: Fixture,
    evidence: Evidence,
    reach: (u8, u8),
    expected: (&str, &str, &str, &str),
    expire: bool,
) {
    let schema = schema();
    let (mut store, key) = install(&fixture, &schema, false);
    let target = if expire { CRITICAL } else { WORKSTATION };
    let mut facts = Facts::new(target, reach.1, evidence);
    let config = fixture.directory.path().join("host.json");
    write_config(&config, &json!({WORKLOAD_ACCESS:true, "label":"baseline"})).unwrap();
    let management = Service::start(&config, false);
    let workload = Service::start(&config, true);
    facts.probes = Some((&management, &workload));
    if expire {
        grant(&fixture, &mut store, &schema, &facts, true);
    }
    let control_calls = Cell::new(0);
    let writer = || Writer {
        facts: &facts,
        config: &config,
        control_calls: &control_calls,
        release_fallback_armed: false,
        readable: true,
    };
    let issuer = LocalIssuer::new(key, HostEstate(writer()), clock);
    let dispatch = Dispatch {
        profile: Profile::Hold,
        schema: &schema,
        facts: &facts,
        attribution: &ATTRIBUTION,
    };

    let isolated = decide(&mut store, &schema, &facts, ISOLATE, None);
    expect(&isolated, expected, reach);
    let request = |allow| Request {
        allow,
        target,
        undo_of: None,
    };
    if expected.3 == "require_approval" {
        assert_eq!(
            dispatch
                .execute(
                    &mut store,
                    &issuer,
                    request(hash(&isolated)),
                    &mut Isolate::default()
                )
                .unwrap_err(),
            ActuationError::Unauthorized
        );
    }
    assert_paths(&management, &workload, "workload");
    assert_eq!(control_calls.get(), 0);
    let approved;
    let allowed = if expected.3 == "require_approval" {
        approved = approve(&fixture, &mut store, &schema, &facts, ISOLATE, &isolated);
        &approved
    } else {
        &isolated
    };
    let activated = dispatch
        .execute(
            &mut store,
            &issuer,
            request(hash(allowed)),
            &mut Isolate::default(),
        )
        .unwrap();
    let activated = activated.value();
    let until: DateTime<Utc> = activated["lease_until"].as_str().unwrap().parse().unwrap();
    let at: DateTime<Utc> = activated["recorded"].as_str().unwrap().parse().unwrap();
    assert_eq!(until - at, Duration::hours(1));
    assert_eq!(activated["event"], "carried_out");
    assert_eq!(activated["decision"], hash(allowed));
    assert_eq!(activated["result"], "applied");
    assert_eq!(activated["verified"], true);
    assert_eq!(activated["state_before"], json!({WORKLOAD_ACCESS:true}));
    assert_eq!(read_config(&config).unwrap()["label"], "baseline");
    assert_paths(&management, &workload, "denied");

    let mut expiry = HostEstate(writer());
    if expire {
        store
            .restrict(
                "hold-release-lock",
                json!({"lock": {"id":"hold-release-lock","highest":"A0",
            "action_types":[RELEASE], "scope":format!("resource.id == \"{target}\"")}}),
                OWNER,
                clock(),
            )
            .unwrap();
        let denied = decide(&mut store, &schema, &facts, RELEASE, None);
        assert_eq!(decision(&denied)["outcome"], "advise");
        assert_eq!(
            dispatch
                .execute(
                    &mut store,
                    &issuer,
                    Request {
                        undo_of: Some(hash(allowed)),
                        ..request(hash(&denied))
                    },
                    &mut Release::default()
                )
                .unwrap_err(),
            ActuationError::Unauthorized
        );
        assert_eq!(control_calls.get(), 1);
        assert_paths(&management, &workload, "denied");

        store
            .restrict("hold-pause", json!({"pause_switch":true}), OWNER, clock())
            .unwrap();
        assert_eq!(
            decision(&decide(&mut store, &schema, &facts, ISOLATE, None))["lowered_by"],
            json!([{"pause_switch":true, "highest":"A0"}])
        );
        write_config(
            &config,
            &json!({WORKLOAD_ACCESS:false, "label":"changed during lease"}),
        )
        .unwrap();
        let monotonic = Instant::now();
        let mut next_report = monotonic;
        loop {
            let now = clock();
            if now >= until {
                break;
            }
            assert!(
                store
                    .reconcile_leases(&mut expiry, &schema, now)
                    .unwrap()
                    .ends
                    .is_empty()
            );
            assert_paths(&management, &workload, "denied");
            if Instant::now() >= next_report {
                println!(
                    "HF_HOLD waiting_for_real_expiry remaining={}s",
                    (until - clock()).num_seconds()
                );
                next_report += std::time::Duration::from_secs(60);
            }
            thread::sleep(std::time::Duration::from_secs(5));
            assert!(monotonic.elapsed() < std::time::Duration::from_secs(3700));
        }
        let ended = store
            .reconcile_leases(&mut expiry, &schema, clock())
            .unwrap();
        assert!(ended.notices.is_empty());
        assert_eq!(ended.ends.len(), 1);
        let record = ended.ends[0].value();
        assert_eq!(record["event"], "ended");
        assert_eq!(record["decision"], hash(allowed));
        assert_eq!(record["result"], "applied");
        assert_eq!(record["verified"], true);
        assert_eq!(
            read_config(&config).unwrap()["label"],
            "changed during lease"
        );
    } else {
        let asked = decide(&mut store, &schema, &facts, RELEASE, None);
        let released = approve(&fixture, &mut store, &schema, &facts, RELEASE, &asked);
        let undone = dispatch
            .execute(
                &mut store,
                &issuer,
                Request {
                    undo_of: Some(hash(allowed)),
                    ..request(hash(&released))
                },
                &mut Release::default(),
            )
            .unwrap();
        assert_eq!(undone.value()["event"], "undone");
        assert_eq!(undone.value()["decision"], hash(allowed));
        assert_eq!(undone.value()["undo_decision"], hash(&released));
        assert_eq!(undone.value()["result"], "applied");
        assert_eq!(undone.value()["verified"], true);
    }
    assert_paths(&management, &workload, "workload");
    assert_eq!(control_calls.get(), 2);
    assert!(
        store
            .reconcile_leases(&mut expiry, &schema, clock())
            .unwrap()
            .ends
            .is_empty()
    );
    let head = store.records().last().unwrap().value().clone();
    drop(store);
    fixture.verify(&fixture.directory.path().join("signed-signers.json"), &head);
    drop(issuer);
    management.finish();
    workload.finish();
    println!(
        "HF_HOLD target={target} band={} level={} management=available workload=restored expiry={expire}",
        expected.1, expected.2
    );
}

#[test]
#[ignore = "requires a fresh disconnected range admission and one real one-hour lease"]
fn range_host_isolation() {
    requested_release(Fixture::new);
    range_case(
        Fixture::new(),
        Evidence::Corroborated,
        (1, 3),
        ("corroborated", "high", "A3", "allow"),
        true,
    );
}

pub(super) fn requested_release(fixture: impl Fn() -> Fixture) {
    range_case(
        fixture(),
        Evidence::Mechanical,
        (1, 1),
        ("mechanical", "low", "A3", "allow"),
        false,
    );
    range_case(
        fixture(),
        Evidence::Corroborated,
        (1, 1),
        ("corroborated", "moderate", "A2", "allow"),
        false,
    );
    range_case(
        fixture(),
        Evidence::Single,
        (1, 1),
        ("single", "moderate", "A1", "require_approval"),
        false,
    );
}
