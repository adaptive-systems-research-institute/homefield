use std::{
    io,
    sync::{Arc, Mutex},
};

use homefield::{
    actuation::{
        ActuationError, Adapter, Capability, Operation,
        dispatch::{Attempt, Dispatch, Effect, ExecutionFacts, Profile, Request},
    },
    authority::{
        broker::{LocalEstate, LocalIssuer},
        candidate::WitnessSeed,
        store::PolicyRequest,
    },
    estate::snapshot::Snapshot,
    formats::Kind,
    gate::facts::FactSchema,
    ledger::{Attribution, ResultKind},
};

use super::*;

const ACTION: &str = "repair_configuration";
const PRIMARY: &str = "service:management";
const OTHER: &str = "service:website";
const ADAPTER: &str = "local-test-repair";
const BACKEND_DIAGNOSTIC: &str = "disposable issuer private diagnostic";
const ATTRIBUTION: Attribution<'static> = Attribution {
    agent: "agent:broker-fixture",
    model: "none",
    harness: "broker-fixture",
    settings_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    tokens: 0,
    seconds: 0,
};

struct TestClock {
    at: DateTime<Utc>,
    advance_after_read: Option<DateTime<Utc>>,
}

impl TestClock {
    fn new(at: DateTime<Utc>) -> Self {
        Self {
            at,
            advance_after_read: None,
        }
    }

    fn read(&mut self) -> DateTime<Utc> {
        let at = self.at;
        if let Some(next) = self.advance_after_read.take() {
            self.at = next;
        }
        at
    }
}

#[derive(Default)]
struct Estate {
    effects: Mutex<Vec<String>>,
    fail: Mutex<bool>,
}

struct Backend(Arc<Estate>);

impl LocalEstate for Backend {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        operation.adapter == ADAPTER
            && operation.action_type == ACTION
            && matches!(operation.target, PRIMARY | OTHER)
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        if *self.0.fail.lock().unwrap() {
            return Err(io::Error::other(BACKEND_DIAGNOSTIC));
        }
        self.0
            .effects
            .lock()
            .unwrap()
            .push(attempt.operation.target.into());
        Ok(Effect {
            at: attempt.at,
            result: ResultKind::Applied,
            before: serde_json::Map::new(),
            after: serde_json::Map::new(),
        })
    }
}

#[derive(Default)]
struct Probe<'a, const WRONG_ADAPTER: bool> {
    before_effect: Option<&'a dyn Fn()>,
    refuse: bool,
    calls: usize,
    diagnostics: Vec<String>,
}

impl<const WRONG_ADAPTER: bool> Adapter for Probe<'_, WRONG_ADAPTER> {
    const ID: &'static str = if WRONG_ADAPTER {
        "local-test-alternate"
    } else {
        ADAPTER
    };
    const ACTION_TYPE: &'static str = ACTION;

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        self.calls += 1;
        self.diagnostics.push(format!("{capability:?}"));
        if self.refuse {
            return Ok(());
        }
        let different_target = if operation.target == PRIMARY {
            OTHER
        } else {
            PRIMARY
        };
        let different_arguments = json!({"artifact": different_target});
        for changed in [
            Operation {
                adapter: Probe::<true>::ID,
                ..operation
            },
            Operation {
                action_type: "restore_configuration",
                ..operation
            },
            Operation {
                verb: "different_verb",
                ..operation
            },
            Operation {
                target: different_target,
                ..operation
            },
            Operation {
                arguments: &different_arguments,
                ..operation
            },
        ] {
            assert_eq!(
                capability.apply(changed),
                Err(ActuationError::ScopeMismatch)
            );
        }
        if let Some(before_effect) = self.before_effect {
            before_effect();
        }
        let result = capability.apply(operation);
        if result.is_ok() || result == Err(ActuationError::EffectFailed) {
            assert_eq!(capability.apply(operation), Err(ActuationError::Inactive));
        }
        if let Err(error) = result {
            self.diagnostics.push(error.to_string());
        }
        result
    }
}

fn ledger_key(fixture: &Fixture) -> LedgerKey {
    LedgerKey::from_openssh(&fs::read_to_string(fixture.root.join("ledger.pub")).unwrap()).unwrap()
}

fn open_store(fixture: &Fixture) -> AuthorityStore {
    AuthorityStore::open(
        &fixture.root,
        "person:owner",
        ["component:local-owner-cli".to_owned()],
        &ledger_key(fixture),
        ssh_key::PrivateKey::read_openssh_file(fixture.root.join("ledger")).unwrap(),
    )
    .unwrap()
}

struct Decisions<'a> {
    fixture: &'a Fixture,
    schema: FactSchema,
    snapshot: Snapshot,
    request: Value,
    rechecks: BTreeMap<String, homefield::catalog::Recheck>,
}

impl ExecutionFacts for Decisions<'_> {
    fn runtime(&self, _now: DateTime<Utc>) -> RuntimeSnapshot<'_> {
        self.runtime()
    }

    fn snapshot(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<Snapshot>, homefield::formats::FormatError> {
        Ok(EstateStore::open(self.fixture.root.join("estate"))
            .unwrap()
            .snapshot_at(now)
            .unwrap()
            .map(|(_, snapshot)| snapshot))
    }
}

impl Decisions<'_> {
    fn dispatcher(&self) -> Dispatch<'_> {
        Dispatch {
            profile: Profile::Harden,
            schema: &self.schema,
            facts: self,
            attribution: &ATTRIBUTION,
        }
    }

    fn dispatch<const WRONG: bool>(
        &self,
        issuer: &LocalIssuer<Backend>,
        store: &mut AuthorityStore,
        allow: &str,
        adapter: &mut Probe<'_, WRONG>,
    ) -> Result<(), ActuationError> {
        let target = store
            .records()
            .iter()
            .find_map(|record| {
                let value = record.value();
                (value["event"] == "decided" && value["decision"] == allow)
                    .then(|| value["document"]["target"].as_str())
                    .flatten()
            })
            .unwrap_or_default()
            .to_owned();
        self.dispatcher()
            .execute(
                store,
                issuer,
                Request {
                    allow,
                    target: &target,
                    undo_of: None,
                },
                adapter,
            )
            .map(drop)
    }

    fn request(&self, target: &str) -> Value {
        let mut request = self.request.clone();
        request["target"] = json!(target);
        request["arguments"]["artifact"] = json!(target);
        request
    }

    fn runtime(&self) -> RuntimeSnapshot<'_> {
        RuntimeSnapshot {
            pause: Some(false),
            hourly_count: Some(0),
            ledger_writable: true,
            rechecks: &self.rechecks,
        }
    }

    fn decide(
        &self,
        store: &mut AuthorityStore,
        request: &Value,
        now: DateTime<Utc>,
        asking: Option<&str>,
    ) -> Document {
        store
            .decide(
                &self.schema,
                PolicyRequest {
                    now,
                    request: RequestInput::Decoded(request),
                    runtime: self.runtime(),
                    asking,
                },
                &ATTRIBUTION,
                || Ok(Some(&self.snapshot)),
                |_| None,
            )
            .unwrap()
    }

    fn allow(&self, store: &mut AuthorityStore, target: &str, now: DateTime<Utc>) -> Document {
        let request = self.request(target);
        let ask = self.decide(store, &request, now, None);
        assert_eq!(ask.value()["document"]["outcome"], "require_approval");
        let ask_hash = hash(&ask);
        store
            .answer(&self.answer(&ask, "approve", now), now)
            .unwrap();
        let allow = self.decide(store, &request, now, Some(ask_hash));
        assert_eq!(allow.value()["document"]["outcome"], "allow");
        allow
    }

    fn answer(&self, ask: &Document, answer: &str, now: DateTime<Utc>) -> Document {
        let draft = self.fixture.draft_file(
            "broker-approval.json",
            json!({
                "kind": "approval", "spec": "adf/0.1", "decision": hash(ask),
                "request_hash": ask.value()["document"]["request_hash"],
                "approver": "person:owner", "answer": answer,
                "decided": now.to_rfc3339_opts(SecondsFormat::Secs, true),
            }),
        );
        let signed = self
            .fixture
            .sign(&self.fixture.owner, "person:owner", &draft);
        parsed(&documents(&signed))
    }
}

fn hash(record: &Document) -> &str {
    record.value()["decision"].as_str().unwrap()
}

fn deadline(record: &Document) -> DateTime<Utc> {
    record.value()["document"]["valid_until"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn disposable_issuer_binds_and_tears_down_one_effect_per_signed_allow() {
    let fixture = Fixture::new();
    success(fixture.install(&fixture.owner));
    let original_estate = fs::read(&fixture.export).unwrap();
    let start =
        DateTime::<Utc>::from_timestamp(DateTime::<Utc>::from(SystemTime::now()).timestamp(), 0)
            .unwrap();
    let mut request = documents(&fixture.request);
    request["action_type"] = json!(ACTION);
    let decisions = Decisions {
        fixture: &fixture,
        schema: fact_schema().unwrap(),
        snapshot: EstateStore::open(fixture.root.join("estate"))
            .unwrap()
            .snapshot_at(start)
            .unwrap()
            .unwrap()
            .1,
        request,
        rechecks: BTreeMap::new(),
    };
    let time = Arc::new(Mutex::new(TestClock::new(start)));
    let set_time = |at| time.lock().unwrap().at = at;
    let issuer_clock = Arc::clone(&time);
    let estate = Arc::new(Estate::default());
    let issuer = LocalIssuer::new(
        ledger_key(&fixture),
        Backend(Arc::clone(&estate)),
        move || issuer_clock.lock().unwrap().read(),
    );
    let mut adapter = Probe::<false>::default();
    let mut alternate = Probe::<true>::default();

    let mut store = open_store(&fixture);
    let fresh = decisions.decide(&mut store, &decisions.request(PRIMARY), start, None);
    assert_eq!(fresh.value()["document"]["outcome"], "refuse");
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&fresh), &mut adapter),
        Err(ActuationError::Unauthorized)
    );
    drop(store);
    harden_preparation::activate(&fixture);
    let shadow = value(fixture.use_install("decide", &[fixture.request.as_os_str()]));
    assert_eq!(shadow["document"]["shadow"], true);
    assert_eq!(shadow["document"]["outcome"], "allow");
    let mut store = open_store(&fixture);
    assert_eq!(
        decisions.dispatch(
            &issuer,
            &mut store,
            shadow["decision"].as_str().unwrap(),
            &mut adapter
        ),
        Err(ActuationError::Unauthorized)
    );
    assert_eq!(adapter.calls, 0);

    let start =
        DateTime::<Utc>::from_timestamp(DateTime::<Utc>::from(SystemTime::now()).timestamp(), 0)
            .unwrap();
    set_time(start);
    let default_allow = decisions.allow(&mut store, PRIMARY, start);
    let second_allow = decisions.allow(&mut store, OTHER, start);
    let expired_allow = decisions.allow(&mut store, PRIMARY, start);
    let ends = deadline(&default_allow);
    let other_ledger =
        LedgerKey::from_openssh(&fs::read_to_string(fixture.other.with_extension("pub")).unwrap())
            .unwrap();
    let foreign_issuer =
        LocalIssuer::new(other_ledger, Backend(Arc::clone(&estate)), move || start);
    assert_eq!(
        decisions.dispatch(
            &foreign_issuer,
            &mut store,
            hash(&default_allow),
            &mut adapter
        ),
        Err(ActuationError::Unauthorized)
    );
    assert_eq!(ends - start, Duration::minutes(5));
    set_time(ends - Duration::nanoseconds(1));
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&default_allow), &mut alternate),
        Err(ActuationError::ScopeMismatch)
    );
    assert_eq!(alternate.calls, 0);
    decisions
        .dispatch(&issuer, &mut store, hash(&default_allow), &mut adapter)
        .unwrap();
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&default_allow), &mut adapter),
        Err(ActuationError::AlreadyIssued)
    );
    assert_eq!(
        decisions.dispatch(
            &issuer,
            &mut store,
            hash(&second_allow),
            &mut Probe::<false> {
                before_effect: Some(&|| set_time(ends)),
                ..Default::default()
            }
        ),
        Err(ActuationError::Expired)
    );
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&expired_allow), &mut adapter),
        Err(ActuationError::Expired)
    );
    assert_eq!(*estate.effects.lock().unwrap(), [PRIMARY]);

    let previous_policy = decisions.allow(&mut store, OTHER, ends);
    let repair = parsed(&decisions.request(PRIMARY));
    let mut undo = decisions.request(PRIMARY);
    undo["action_type"] = json!("restore_configuration");
    let undo = parsed(&undo);
    let witnesses = [("repair", &repair), ("restore", &undo)].map(|(id, request)| WitnessSeed {
        id,
        request,
        estate: Some(&decisions.snapshot),
        findings: &[],
        rechecks: &decisions.rechecks,
    });
    shorten_window(&fixture, &decisions, &mut store, ends, &witnesses);
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&previous_policy), &mut adapter),
        Err(ActuationError::Unauthorized)
    );
    let revoked = decisions.allow(&mut store, OTHER, ends);
    let abandoned = decisions.allow(&mut store, OTHER, ends);
    let outage = decisions.allow(&mut store, OTHER, ends);
    let interrupted = decisions.allow(&mut store, OTHER, ends);
    let failed = decisions.allow(&mut store, OTHER, ends);
    let valid = decisions.allow(&mut store, OTHER, ends);
    let late = decisions.allow(&mut store, OTHER, ends);
    let limit = deadline(&valid);
    assert_eq!(limit - ends, Duration::seconds(7));
    set_time(limit - Duration::nanoseconds(1));
    assert_eq!(
        decisions.dispatch(
            &issuer,
            &mut store,
            hash(&revoked),
            &mut Probe::<false> {
                before_effect: Some(&|| issuer.revoke(hash(&revoked))),
                ..Default::default()
            }
        ),
        Err(ActuationError::Inactive)
    );
    assert_eq!(
        decisions.dispatch(
            &issuer,
            &mut store,
            hash(&abandoned),
            &mut Probe::<false> {
                refuse: true,
                ..Default::default()
            }
        ),
        Err(ActuationError::NoEffect)
    );
    for spent in [&revoked, &abandoned] {
        assert_eq!(
            decisions.dispatch(&issuer, &mut store, hash(spent), &mut adapter),
            Err(ActuationError::AlreadyIssued)
        );
    }
    issuer.set_available(false).unwrap();
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&outage), &mut adapter),
        Err(ActuationError::Unavailable)
    );
    assert_eq!(*estate.effects.lock().unwrap(), [PRIMARY]);
    issuer.set_available(true).unwrap();
    assert_eq!(
        decisions.dispatch(
            &issuer,
            &mut store,
            hash(&interrupted),
            &mut Probe::<false> {
                before_effect: Some(&|| {
                    issuer.set_available(false).unwrap();
                    issuer.set_available(true).unwrap();
                }),
                ..Default::default()
            }
        ),
        Err(ActuationError::Inactive)
    );
    *estate.fail.lock().unwrap() = true;
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&failed), &mut adapter),
        Err(ActuationError::EffectFailed)
    );
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&failed), &mut adapter),
        Err(ActuationError::AlreadyIssued)
    );
    *estate.fail.lock().unwrap() = false;
    decisions
        .dispatch(&issuer, &mut store, hash(&valid), &mut adapter)
        .unwrap();
    assert_eq!(
        decisions.dispatch(
            &issuer,
            &mut store,
            hash(&late),
            &mut Probe::<false> {
                before_effect: Some(&|| time.lock().unwrap().advance_after_read = Some(limit)),
                ..Default::default()
            }
        ),
        Err(ActuationError::Expired)
    );
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&outage), &mut adapter),
        Err(ActuationError::Expired)
    );
    set_time(limit - Duration::nanoseconds(1));
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&valid), &mut adapter),
        Err(ActuationError::Unavailable)
    );
    let before_pause = limit + Duration::seconds(1);
    let paused_allow = decisions.allow(&mut store, OTHER, before_pause);
    let stop = store
        .restrict(
            "broker-pause",
            json!({"pause_switch": true}),
            "component:local-owner-cli",
            before_pause + Duration::seconds(1),
        )
        .unwrap();
    let lifted = before_pause + Duration::seconds(2);
    let draft = fixture.draft_file(
        "broker-lift.json",
        json!({
            "kind": "lift", "spec": "adf/0.1", "signatures": [],
            "lifts": document_hash(&stop.value()["document"]).unwrap(),
            "signed": lifted.to_rfc3339_opts(SecondsFormat::Secs, true),
        }),
    );
    let signed = fixture.sign(&fixture.owner, "person:owner", &draft);
    store
        .lift(
            &decisions.schema,
            &parsed(&documents(&signed)),
            lifted,
            &witnesses,
        )
        .unwrap();
    assert!(lifted < deadline(&paused_allow));
    assert_eq!(
        store
            .compile(&decisions.schema, lifted)
            .unwrap()
            .policy_digest(),
        paused_allow.value()["document"]["policy_digest"]
            .as_str()
            .unwrap()
    );
    set_time(lifted);
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&paused_allow), &mut adapter),
        Err(ActuationError::Unauthorized)
    );
    assert_eq!(*estate.effects.lock().unwrap(), [PRIMARY, OTHER]);
    assert_eq!(fs::read(&fixture.export).unwrap(), original_estate);
    assert!(
        adapter
            .diagnostics
            .contains(&"Capability([redacted])".into())
    );
    assert!(adapter.diagnostics.contains(&"estate effect failed".into()));
    for text in adapter.diagnostics.iter().cloned().chain(
        store
            .records()
            .iter()
            .map(|record| record.value().to_string()),
    ) {
        assert!(!text.contains(BACKEND_DIAGNOSTIC));
    }
}

#[test]
fn pending_capability_checks_authority_at_grant_expiry() {
    let fixture = Fixture::new();
    success(fixture.install(&fixture.owner));
    harden_preparation::activate(&fixture);
    let mut store = open_store(&fixture);
    let now =
        DateTime::<Utc>::from_timestamp(DateTime::<Utc>::from(SystemTime::now()).timestamp(), 0)
            .unwrap();
    let expires = now + Duration::seconds(3);
    let mut request = documents(&fixture.request);
    request["action_type"] = json!(ACTION);
    let decisions = Decisions {
        fixture: &fixture,
        schema: fact_schema().unwrap(),
        snapshot: EstateStore::open(fixture.root.join("estate"))
            .unwrap()
            .snapshot_at(now)
            .unwrap()
            .unwrap()
            .1,
        request,
        rechecks: BTreeMap::new(),
    };
    let repair = parsed(&decisions.request(PRIMARY));
    let mut undo = decisions.request(PRIMARY);
    undo["action_type"] = json!("restore_configuration");
    let undo = parsed(&undo);
    let witnesses = [("repair", &repair), ("restore", &undo)].map(|(id, request)| WitnessSeed {
        id,
        request,
        estate: Some(&decisions.snapshot),
        findings: &[],
        rechecks: &decisions.rechecks,
    });
    let draft = fixture.draft_file(
        "broker-expiring-grant.json",
        json!({
            "kind": "grant", "spec": "adf/0.1", "id": "broker-expiring-grant",
            "state": "proposed", "signers": ["person:owner"], "signatures": [],
            "expires": expires.to_rfc3339_opts(SecondsFormat::Secs, true),
            "scope": "true", "action_types": [ACTION], "level": "A1"
        }),
    );
    let signed = parsed(&documents(&fixture.sign(
        &fixture.owner,
        "person:owner",
        &draft,
    )));
    let submission = store
        .submit_grant(&decisions.schema, &signed, None, now, &witnesses)
        .unwrap();
    assert!(matches!(
        submission,
        homefield::authority::store::GrantSubmission::Activated(_)
    ));

    let timely = decisions.allow(&mut store, PRIMARY, now);
    let delayed = decisions.allow(&mut store, OTHER, now);
    let delayed_use = decisions.allow(&mut store, OTHER, now);
    assert!(expires < deadline(&delayed));
    assert_ne!(
        store
            .compile(&decisions.schema, now)
            .unwrap()
            .policy_digest(),
        store
            .compile(&decisions.schema, expires)
            .unwrap()
            .policy_digest()
    );
    let time = Arc::new(Mutex::new(TestClock::new(
        expires - Duration::nanoseconds(1),
    )));
    let issuer_clock = Arc::clone(&time);
    let estate = Arc::new(Estate::default());
    let issuance_clock = Mutex::new(TestClock {
        at: expires - Duration::nanoseconds(1),
        advance_after_read: Some(expires),
    });
    let expiring_issuer = LocalIssuer::new(
        ledger_key(&fixture),
        Backend(Arc::clone(&estate)),
        move || issuance_clock.lock().unwrap().read(),
    );
    let mut adapter = Probe::<false>::default();
    assert_eq!(
        decisions.dispatch(&expiring_issuer, &mut store, hash(&delayed), &mut adapter),
        Err(ActuationError::Unauthorized)
    );
    assert_eq!(adapter.calls, 0);

    let issuer = LocalIssuer::new(
        ledger_key(&fixture),
        Backend(Arc::clone(&estate)),
        move || issuer_clock.lock().unwrap().read(),
    );
    decisions
        .dispatch(
            &issuer,
            &mut store,
            hash(&timely),
            &mut Probe::<false>::default(),
        )
        .unwrap();
    assert_eq!(
        decisions.dispatch(
            &issuer,
            &mut store,
            hash(&delayed_use),
            &mut Probe::<false> {
                before_effect: Some(&|| time.lock().unwrap().advance_after_read = Some(expires)),
                ..Default::default()
            },
        ),
        Err(ActuationError::Unauthorized)
    );
    assert_eq!(*estate.effects.lock().unwrap(), [PRIMARY]);
}

fn shorten_window(
    fixture: &Fixture,
    decisions: &Decisions<'_>,
    store: &mut AuthorityStore,
    at: DateTime<Utc>,
    witnesses: &[WitnessSeed<'_>],
) {
    let active = store.version(Kind::Defaults, "").unwrap();
    let mut shorter = active.value().clone();
    shorter["replaces"] = json!(document_hash(active.value()).unwrap());
    shorter["decision_valid_for"] = json!("7s");
    let draft = fixture.draft_file("broker-defaults.json", shorter);
    let signed = fixture.sign(&fixture.owner, "person:owner", &draft);
    store
        .activate_version(
            &decisions.schema,
            &parsed(&documents(&signed)),
            at,
            witnesses,
        )
        .unwrap();
}

fn wall_time() -> DateTime<Utc> {
    SystemTime::now().into()
}

fn wait_until(when: DateTime<Utc>) {
    while let Ok(left) = (when - wall_time()).to_std() {
        std::thread::sleep(left.min(std::time::Duration::from_millis(250)));
    }
}

// Run only through the disconnected controller. The normal suite tests the
// exact nanosecond boundary with a controlled clock. Here the issuer and
// adapter must cross the original deadline using the guest's own clock.
pub(super) fn measure_expiry(seconds: i64) {
    use std::cell::Cell;

    let fixture = Fixture::new();
    success(fixture.install(&fixture.owner));
    let initial = fs::read(&fixture.export).unwrap();
    harden_preparation::activate(&fixture);
    let mut store = open_store(&fixture);
    let now = DateTime::from_timestamp(wall_time().timestamp(), 0).unwrap();
    let mut request = documents(&fixture.request);
    request["action_type"] = json!(ACTION);
    let decisions = Decisions {
        fixture: &fixture,
        schema: fact_schema().unwrap(),
        snapshot: EstateStore::open(fixture.root.join("estate"))
            .unwrap()
            .snapshot_at(now)
            .unwrap()
            .unwrap()
            .1,
        request,
        rechecks: BTreeMap::new(),
    };
    if seconds == 7 {
        let repair = parsed(&decisions.request(PRIMARY));
        let mut undo = decisions.request(PRIMARY);
        undo["action_type"] = json!("restore_configuration");
        let undo = parsed(&undo);
        let witnesses =
            [("repair", &repair), ("restore", &undo)].map(|(id, request)| WitnessSeed {
                id,
                request,
                estate: Some(&decisions.snapshot),
                findings: &[],
                rechecks: &decisions.rechecks,
            });
        shorten_window(&fixture, &decisions, &mut store, now, &witnesses);
    }
    let estate = Arc::new(Estate::default());
    let issuer = LocalIssuer::new(
        ledger_key(&fixture),
        Backend(Arc::clone(&estate)),
        wall_time,
    );
    let start = DateTime::from_timestamp(wall_time().timestamp(), 0).unwrap();
    let held = decisions.allow(&mut store, PRIMARY, start);
    let late = decisions.allow(&mut store, OTHER, start);
    let until = deadline(&held);
    assert_eq!(until - start, Duration::seconds(seconds));
    assert_eq!(deadline(&late), until);
    assert_ne!(hash(&held), hash(&late));

    wait_until(until - Duration::seconds(2));
    let admitted = Cell::new(None);
    let attempted = Cell::new(None);
    let hold = || {
        let issued = wall_time();
        assert!(issued < until);
        admitted.set(Some(issued));
        wait_until(until);
        attempted.set(Some(wall_time()));
    };
    let mut adapter = Probe::<false> {
        before_effect: Some(&hold),
        ..Default::default()
    };
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&held), &mut adapter),
        Err(ActuationError::Expired)
    );
    assert_eq!(adapter.calls, 1);
    let use_at = attempted.get().unwrap();
    let issue_at = wall_time();
    assert!(use_at >= until && issue_at >= use_at);
    assert_eq!(
        decisions.dispatch(&issuer, &mut store, hash(&late), &mut adapter),
        Err(ActuationError::Expired)
    );
    assert_eq!(adapter.calls, 1);
    assert!(estate.effects.lock().unwrap().is_empty());
    assert_eq!(fs::read(&fixture.export).unwrap(), initial);
    println!(
        "HF_TIMING {}",
        json!({
            "seconds":seconds, "held":hash(&held), "late":hash(&late),
            "decided":start, "valid_until":until, "received":admitted.get().unwrap(),
            "use_attempt":use_at, "issue_attempt":issue_at, "use":"expired",
            "issue":"expired", "effects":0
        })
    );
}

#[test]
#[ignore = "requires a fresh disconnected range admission"]
fn range_broker_short() {
    measure_expiry(7);
}

#[test]
#[ignore = "requires a fresh disconnected range admission"]
fn range_broker_default() {
    measure_expiry(300);
}

#[path = "dispatch.rs"]
mod dispatch;
