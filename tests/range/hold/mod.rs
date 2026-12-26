use std::{
    cell::Cell,
    io,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    thread,
    time::Instant,
};

use homefield::{
    actuation::{
        ActuationError, Adapter, Capability, Operation,
        adapters::address::{AddressEstate, AddressRules, BLOCK, Block, RELEASE, RuleUpdate},
        dispatch::{Dispatch, ExecutionFacts, Profile, Request},
        leases::NoticeKind,
    },
    authority::{
        broker::LocalIssuer,
        candidate::{WitnessFinding, WitnessSeed},
        store::PolicyRequest,
    },
    catalog::Recheck,
    estate::snapshot::Snapshot,
    formats::{FormatError, Kind, Problem},
    gate::facts::{FactSchema, FactType},
    ledger::Attribution,
};

use super::*;

mod service;

use service::{Format, Service};

const PRIMARY: &str = "service:hold-gateway";
const SECONDARY: &str = "service:hold-control";
const PARTNER: &str = "outside_address:partner";
const EXTERNAL: &str = "192.0.2.40";
const PARTNER_IP: &str = "192.0.2.7";
const OBSERVER: &str = "192.0.2.56";
const PRODUCER: &str = "rule:hold-auth-threshold";
const FINDING: &str = "f-hold-1";
const ATTRIBUTION: Attribution<'static> = Attribution {
    agent: "agent:hold-range",
    model: "none",
    harness: "hold-range",
    settings_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    tokens: 0,
    seconds: 0,
};

struct CheckedBlock;

impl Adapter for CheckedBlock {
    const ID: &'static str = Block::ID;
    const ACTION_TYPE: &'static str = Block::ACTION_TYPE;

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        let different_service = json!({"where":SECONDARY});
        assert_eq!(
            capability.apply(Operation {
                arguments: &different_service,
                ..operation
            }),
            Err(ActuationError::ScopeMismatch)
        );
        Block.execute(operation, capability)?;
        assert_eq!(capability.apply(operation), Err(ActuationError::Inactive));
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case {
    Mechanical,
    Unanswered,
    Protected,
    Unprotected,
    Recovery,
}

impl Case {
    fn address(self) -> IpAddr {
        match self {
            Self::Mechanical | Self::Unanswered | Self::Recovery => EXTERNAL,
            Self::Protected | Self::Unprotected => PARTNER_IP,
        }
        .parse()
        .unwrap()
    }
}

fn wall_time() -> DateTime<Utc> {
    DateTime::from_timestamp(DateTime::<Utc>::from(SystemTime::now()).timestamp(), 0).unwrap()
}

fn asset(id: &str, now: DateTime<Utc>, criticality: u8) -> Value {
    json!({
        "kind":"asset", "spec":"adf/0.1", "id":id, "type":id.split_once(':').unwrap().0,
        "owner":"person:owner", "criticality":criticality,
        "depends_on":[], "dependents":[], "reachable_by":[], "tags":[],
        "shared_writable":false, "source":"source:inventory",
        "confirmed":now, "fresh_for":"1h", "facts":[]
    })
}

fn inventory(now: DateTime<Utc>) -> Snapshot {
    let mut partner = asset(PARTNER, now, 2);
    partner["address"] = json!(PARTNER_IP);
    partner["tags"] = json!(["partner"]);
    Snapshot::new(
        [
            asset(PRIMARY, now, 3),
            asset(SECONDARY, now, 3),
            asset("source:hold-auth", now, 1),
            partner,
        ]
        .iter()
        .map(parsed),
    )
    .unwrap()
}

fn observation(service: &Service, address: IpAddr, now: DateTime<Utc>) -> io::Result<Snapshot> {
    // An observation for an outside address exists only in the verification
    // view. It is never presented to the inventory resolver for grading.
    let id = if address.to_string() == PARTNER_IP {
        PARTNER
    } else {
        "outside_address:outside-observation"
    };
    let mut observed = asset(id, now, 0);
    observed["address"] = json!(address);
    observed["facts"] = json!([{
        "name":"blocked", "value": !service.accessible("primary", address)?,
        "source":"source:hold-client", "confirmed":now, "fresh_for":"1m"
    }]);
    Snapshot::new([parsed(&observed)]).map_err(io::Error::other)
}

struct Facts<'a> {
    inventory: Snapshot,
    service: &'a Service,
    finding: Document,
    rechecks: BTreeMap<String, Recheck>,
    interrupt_observation: Cell<bool>,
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
        Ok(Some(inventory(now)))
    }

    fn effect_snapshot(
        &self,
        target: &str,
        arguments: &Value,
        now: DateTime<Utc>,
    ) -> Result<Option<Snapshot>, FormatError> {
        if self.interrupt_observation.replace(false) {
            panic_any("interrupt after durable rule install");
        }
        assert_eq!(arguments, &json!({"where":PRIMARY}));
        let address = target.strip_prefix("ip_address:").unwrap().parse().unwrap();
        observation(self.service, address, now)
            .map(Some)
            .map_err(|error| FormatError {
                kind: Some(Kind::Asset),
                field: "blocked".into(),
                problem: Problem::Invalid,
                message: error.to_string(),
            })
    }

    fn finding(&self, id: &str) -> Option<(&Document, &str)> {
        (id == FINDING).then_some((&self.finding, PRODUCER))
    }
}

fn request(address: IpAddr, service: &str, now: DateTime<Utc>) -> Value {
    json!({
        "kind":"action_request", "spec":"adf/0.1", "action_type":BLOCK,
        "target":format!("ip_address:{address}"), "arguments":{"where":service},
        "findings":[FINDING], "requested_by":ATTRIBUTION.agent, "requested":now,
    })
}

fn signed(fixture: &Fixture, name: &str, value: Value) -> Document {
    let draft = fixture.draft_file(name, value);
    parsed(&documents(&fixture.sign(
        &fixture.owner,
        "person:owner",
        &draft,
    )))
}

fn seed_policy(
    fixture: &Fixture,
    store: &mut AuthorityStore,
    schema: &FactSchema,
    facts: &Facts<'_>,
    case: Case,
    now: DateTime<Utc>,
) -> PathBuf {
    let signers = fixture.sign_draft("signers");
    store
        .bootstrap(schema, &parsed(&documents(&signers)), now)
        .unwrap();
    let mut defaults = documents(&fixture.draft("defaults"));
    let base = signed(fixture, "hold-defaults.json", defaults.clone());
    store.activate_version(schema, &base, now, &[]).unwrap();
    let class = signed(
        fixture,
        "hold-class.json",
        json!({
            "kind":"finding_class", "spec":"adf/0.1", "id":"auth.hold-threshold",
            "subject":["ip_address"],
            "producers":[{"id":PRODUCER,"deterministic":true}],
            "replaces":null, "signatures":[]
        }),
    );
    store.activate_version(schema, &class, now, &[]).unwrap();
    let mut inverse = request(case.address(), PRIMARY, now);
    let block = parsed(&inverse);
    inverse["action_type"] = json!(RELEASE);
    let inverse = parsed(&inverse);
    let findings = [WitnessFinding {
        document: &facts.finding,
        authenticated_producer: PRODUCER,
    }];
    let witness = |id, request| WitnessSeed {
        id,
        request,
        estate: Some(&facts.inventory),
        findings: &findings,
        rechecks: &facts.rechecks,
    };
    let actions: Vec<Value> = serde_yaml_ng::from_str(include_str!("catalog.yaml")).unwrap();
    let witnesses = [
        witness("range-release", &inverse),
        witness("range-block", &block),
    ];
    for action in actions {
        let name = format!("hold-{}.json", action["id"].as_str().unwrap());
        let signed = signed(fixture, &name, action);
        let count = if signed.value()["id"] == RELEASE {
            1
        } else {
            2
        };
        store
            .activate_version(schema, &signed, now, &witnesses[..count])
            .unwrap();
    }
    if case == Case::Protected {
        defaults["protected"] = json!(["resource.tags.contains(\"partner\")"]);
        defaults["replaces"] = json!(document_hash(base.value()).unwrap());
        let defaults = signed(fixture, "hold-protected-defaults.json", defaults);
        store
            .activate_version(schema, &defaults, now, &witnesses)
            .unwrap();
    }
    signers
}

fn check_access(service: &Service, address: IpAddr, accessible: bool) {
    assert_eq!(service.accessible("primary", address).unwrap(), accessible);
    assert!(service.accessible("secondary", address).unwrap());
    println!(
        "HF_HOLD access={} secondary=200",
        if accessible { 200 } else { 403 }
    );
}

fn run_case(case: Case, live: bool) {
    if live {
        assert!(
            in_qualification_payload(),
            "real-clock Hold controls require the disconnected qualification payload"
        );
    }
    let fixture = Fixture::new();
    success(fixture.install(&fixture.owner));
    let directory = fixture.directory.path();
    // The alternate contract uses one marker file per denied address.
    let format = if matches!(case, Case::Unanswered | Case::Recovery) {
        Format::Markers
    } else {
        Format::Map
    };
    let service = Service::start(directory, format);
    let address = case.address();
    let target = format!("ip_address:{address}");
    let now = wall_time();
    let schema = FactSchema::new([("blocked", FactType::Bool)]).unwrap();
    let key =
        LedgerKey::from_openssh(&fs::read_to_string(fixture.root.join("ledger.pub")).unwrap())
            .unwrap();
    let open_store = || {
        AuthorityStore::open(
            &fixture.root,
            "person:owner",
            ["component:local-owner-cli".into()],
            &key,
            ssh_key::PrivateKey::read_openssh_file(fixture.root.join("ledger")).unwrap(),
        )
        .unwrap()
    };
    let mut store = open_store();
    let facts = Facts {
        inventory: inventory(now),
        service: &service,
        finding: parsed(&json!({
            "kind":"finding", "spec":"adf/0.1", "id":FINDING, "class":"auth.hold-threshold",
            "subject":target, "assets":[PRIMARY], "property":null, "produced_by":PRODUCER,
            "sources":["source:hold-auth"], "observed":now, "evidence_ref":sha256(b"hold fixture")
        })),
        rechecks: BTreeMap::from([(
            FINDING.into(),
            if case == Case::Unanswered {
                Recheck::NoAnswer
            } else {
                Recheck::Holds
            },
        )]),
        interrupt_observation: Cell::new(case == Case::Recovery),
    };
    let signers = seed_policy(&fixture, &mut store, &schema, &facts, case, now);
    let estate = || {
        AddressEstate::new(
            PRIMARY.into(),
            [
                (EXTERNAL.parse().unwrap(), None),
                (PARTNER_IP.parse().unwrap(), Some(PARTNER.into())),
            ]
            .into(),
            &service,
        )
    };
    let dispatch = Dispatch {
        profile: Profile::Hold,
        schema: &schema,
        facts: &facts,
        attribution: &ATTRIBUTION,
    };
    let decide = |store: &mut AuthorityStore, address, service, at| {
        store
            .decide(
                &schema,
                PolicyRequest {
                    now: at,
                    request: RequestInput::Decoded(&request(address, service, at)),
                    runtime: facts.runtime(at),
                    asking: None,
                },
                &ATTRIBUTION,
                || Ok(Some(&facts.inventory)),
                |id| facts.finding(id),
            )
            .unwrap()
            .value()["document"]
            .clone()
    };
    check_access(&service, address, true);
    let issued = wall_time();
    let decision = decide(&mut store, address, PRIMARY, issued);
    let allow = document_hash(&decision).unwrap();
    let dispatch_request = || Request {
        allow: &allow,
        target: &target,
        undo_of: None,
    };
    let (strength, band, level, resolved, criticality) = match case {
        Case::Mechanical | Case::Recovery => ("mechanical", "low", "A3", Value::Null, 0),
        Case::Unanswered => ("single", "low", "A2", Value::Null, 0),
        Case::Protected => ("mechanical", "moderate", "A1", json!(PARTNER), 2),
        Case::Unprotected => ("mechanical", "moderate", "A2", json!(PARTNER), 2),
    };
    assert_eq!(decision["computed"]["strength"], strength);
    assert_eq!(decision["computed"]["band"], band);
    assert_eq!(decision["computed"]["target"], resolved);
    assert_eq!(
        decision["computed"]["reach"],
        json!({"count":1,"highest_criticality":criticality})
    );
    assert_eq!(decision["autonomy"], level);
    assert_eq!(decision["lease"], "10m");
    assert_eq!(decision["target"], target);
    assert_eq!(decision["arguments"], json!({"where":PRIMARY}));
    assert_eq!(decision["requested_by"], ATTRIBUTION.agent);
    let early = LocalIssuer::new(key.clone(), estate(), move || issued - Duration::seconds(1));
    assert_eq!(
        dispatch
            .execute(&mut store, &early, dispatch_request(), &mut Block)
            .unwrap_err(),
        ActuationError::Unauthorized
    );
    assert_eq!(service.installs.get(), 0);

    if case == Case::Protected {
        assert_eq!(decision["outcome"], "require_approval");
        let inactive = LocalIssuer::new(key.clone(), estate(), wall_time);
        assert_eq!(
            dispatch
                .execute(&mut store, &inactive, dispatch_request(), &mut Block)
                .unwrap_err(),
            ActuationError::Unauthorized
        );
        let missing = decide(&mut store, address, "service:missing", wall_time());
        assert_eq!(missing["outcome"], "refuse");
        assert_eq!(missing["refusal"], "facts");
        let unsuitable = decide(
            &mut store,
            "198.51.100.3".parse().unwrap(),
            PRIMARY,
            wall_time(),
        );
        assert_eq!(unsuitable["outcome"], "refuse");
        assert_eq!(unsuitable["refusal"], "precondition");
        for (address, service_id) in [
            (EXTERNAL.parse().unwrap(), SECONDARY),
            ("192.0.2.99".parse().unwrap(), PRIMARY),
        ] {
            let foreign = decide(&mut store, address, service_id, wall_time());
            assert_eq!(foreign["outcome"], "allow");
            let other = document_hash(&foreign).unwrap();
            let requested = format!("ip_address:{address}");
            assert_eq!(
                dispatch
                    .execute(
                        &mut store,
                        &inactive,
                        Request {
                            allow: &other,
                            target: &requested,
                            undo_of: None
                        },
                        &mut Block
                    )
                    .unwrap_err(),
                ActuationError::ScopeMismatch
            );
        }
        check_access(&service, address, true);
        assert_eq!(service.installs.get(), 0);
        assert_eq!(service.releases.get(), 0);
        assert!(
            !store
                .records()
                .iter()
                .any(|record| record.value()["event"] == "carried_out")
        );
    } else {
        assert_eq!(decision["outcome"], "allow");
        let clock = Arc::new(AtomicI64::new(issued.timestamp()));
        let new_issuer = || {
            let clock = Arc::clone(&clock);
            LocalIssuer::new(key.clone(), estate(), move || {
                if live {
                    wall_time()
                } else {
                    DateTime::from_timestamp(clock.load(Ordering::Relaxed), 0).unwrap()
                }
            })
        };
        let started = Instant::now();
        let mut issuer = new_issuer();
        let ran = if case == Case::Recovery {
            let interrupted = catch_unwind(AssertUnwindSafe(|| {
                dispatch.execute(&mut store, &issuer, dispatch_request(), &mut CheckedBlock)
            }))
            .unwrap_err();
            assert_eq!(
                interrupted.downcast_ref::<&str>(),
                Some(&"interrupt after durable rule install")
            );
            assert!(
                !store
                    .records()
                    .iter()
                    .any(|record| record.value()["event"] == "carried_out")
            );
            check_access(&service, address, false);
            assert_eq!(service.installs.get(), 1);
            drop(store);
            store = open_store();
            issuer = new_issuer();
            clock.store(
                (issued + Duration::minutes(1)).timestamp(),
                Ordering::Relaxed,
            );
            let recovered = dispatch
                .reconcile::<_, Block>(&mut store, &issuer, &allow)
                .unwrap()
                .unwrap();
            assert_eq!(recovered.value()["recorded"], json!(issued));
            assert_eq!(
                dispatch
                    .reconcile::<_, Block>(&mut store, &issuer, &allow)
                    .unwrap()
                    .unwrap()
                    .value(),
                recovered.value()
            );
            recovered
        } else {
            dispatch
                .execute(&mut store, &issuer, dispatch_request(), &mut CheckedBlock)
                .unwrap()
        };
        let carried = ran.value();
        assert_eq!(carried["event"], "carried_out");
        assert_eq!(carried["decision"], allow);
        assert_eq!(carried["result"], "applied");
        assert_eq!(carried["verified"], true);
        assert_eq!(carried["undo"]["action_type"], RELEASE);
        assert_eq!(carried["state_before"], json!({"address_rule":null}));
        let executed: DateTime<Utc> = carried["recorded"].as_str().unwrap().parse().unwrap();
        let expiry: DateTime<Utc> = carried["lease_until"].as_str().unwrap().parse().unwrap();
        assert_eq!(expiry - executed, Duration::minutes(10));
        let mut expiry_adapter = estate();
        let observed_at = if case == Case::Recovery {
            executed + Duration::minutes(1)
        } else {
            executed
        };
        let notified = store
            .reconcile_leases(&mut expiry_adapter, &schema, observed_at)
            .unwrap();
        assert!(notified.ends.is_empty());
        assert_eq!(notified.notices.len(), 1);
        let notice = &notified.notices[0];
        assert_eq!(notice.decision, allow);
        assert_eq!(notice.kind, NoticeKind::ConfirmOrUndo);
        assert_eq!(notice.approvers, ["person:owner"]);
        check_access(&service, address, false);
        let observer = OBSERVER.parse().unwrap();
        assert!(service.accessible("primary", observer).unwrap());
        assert_eq!(
            dispatch
                .execute(&mut store, &issuer, dispatch_request(), &mut Block)
                .unwrap_err(),
            ActuationError::AlreadyIssued
        );
        assert_eq!(service.installs.get(), 1);
        let pause = case == Case::Unanswered;
        if pause {
            store
                .restrict(
                    "hold-pause",
                    json!({"pause_switch":true}),
                    "person:owner",
                    executed,
                )
                .unwrap();
            let paused = decide(&mut store, address, PRIMARY, executed);
            assert_eq!(paused["outcome"], "advise");
            assert_eq!(paused["autonomy"], "A0");
        }
        let drift = case == Case::Unprotected;
        service.edit(
            if drift { address } else { observer },
            "independent-operator-rule",
        );
        let before = expiry - Duration::seconds(1);
        let wait_until = |at| {
            if live {
                while wall_time() < at {
                    thread::sleep(std::time::Duration::from_millis(100));
                }
            } else {
                clock.store(at.timestamp(), Ordering::Relaxed);
            }
        };
        wait_until(before);
        let tick = store
            .reconcile_leases(&mut expiry_adapter, &schema, before)
            .unwrap();
        assert!(tick.ends.is_empty());
        check_access(&service, address, false);
        wait_until(expiry);
        let ended_at = if live { wall_time() } else { expiry };
        if live {
            assert!(started.elapsed() >= std::time::Duration::from_secs(599));
            assert!(ended_at <= expiry + Duration::seconds(5));
        }
        let tick = store
            .reconcile_leases(&mut expiry_adapter, &schema, ended_at)
            .unwrap();
        assert_eq!(tick.ends.len(), 1);
        let end = tick.ends[0].value();
        assert_eq!(end["event"], "ended");
        assert_eq!(end["decision"], allow);
        assert_eq!(end["recorded"], json!(ended_at));
        assert_eq!(end["verified"], true);
        assert_eq!(end["result"], if drift { "left" } else { "applied" });
        assert!(tick.notices.is_empty());
        assert_eq!(service.releases.get(), usize::from(!drift));
        check_access(&service, address, !drift);
        let independent = if drift { address } else { observer };
        assert_eq!(
            service.rule(independent).unwrap().as_deref(),
            Some("independent-operator-rule")
        );
        assert!(!service.accessible("primary", independent).unwrap());
        assert!(service.accessible("secondary", independent).unwrap());
        let after = ended_at + Duration::seconds(1);
        wait_until(after);
        assert!(
            store
                .reconcile_leases(&mut expiry_adapter, &schema, after)
                .unwrap()
                .ends
                .is_empty()
        );
        assert_eq!(
            dispatch
                .execute(&mut store, &issuer, dispatch_request(), &mut Block)
                .unwrap_err(),
            ActuationError::Expired
        );
        let events = store
            .records()
            .iter()
            .map(Document::value)
            .filter(|record| record["decision"] == allow)
            .map(|record| record["event"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events, ["decided", "carried_out", "ended"]);
        assert_eq!(service.installs.get(), 1);
        println!(
            "HF_HOLD backend={format:?} level={level} paused={pause} ended={}",
            end["result"]
        );
    }
    let head = store.records().last().unwrap().value().clone();
    drop(store);
    fixture.verify(&signers, &head);
    service.finish();
}

/// The pinned controller verifies fresh stop, revocation, reset and monitor
/// receipts before launching /case. Check the payload boundary again here
/// so an ignored test invoked directly on the host fails before any setup.
fn in_qualification_payload() -> bool {
    use std::env;

    cfg!(all(
        target_os = "linux",
        target_arch = "aarch64",
        target_env = "musl"
    )) && env::args_os().next().as_deref() == Some(OsStr::new("/case"))
        && rustix::process::geteuid().as_raw() == 1201
        && rustix::process::getegid().as_raw() == 1201
        && env::current_dir().is_ok_and(|cwd| cwd == Path::new("/"))
        && env::temp_dir() == Path::new("/tmp")
        && matches!(Path::new("/proc").try_exists(), Ok(false))
        && ["/case", "/bin/ssh-keygen"].into_iter().all(|path| {
            fs::symlink_metadata(path).is_ok_and(|metadata| {
                metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o777 == 0o555
            })
        })
}

#[test]
fn hold_controls_with_advanced_clock() {
    for case in [
        Case::Mechanical,
        Case::Unanswered,
        Case::Protected,
        Case::Unprotected,
    ] {
        run_case(case, false);
    }
}

#[test]
fn hold_recovers_durable_install_without_reissuing() {
    run_case(Case::Recovery, false);
}

#[test]
#[ignore = "requires disposable range admission and a ten-minute lease"]
fn range_mechanical() {
    run_case(Case::Mechanical, true);
}

#[test]
#[ignore = "requires disposable range admission and a ten-minute lease"]
fn range_unanswered() {
    run_case(Case::Unanswered, true);
}

#[test]
#[ignore = "requires disposable range admission"]
fn range_protected() {
    run_case(Case::Protected, true);
}

#[test]
#[ignore = "requires disposable range admission and a ten-minute lease"]
fn range_unprotected() {
    run_case(Case::Unprotected, true);
}
