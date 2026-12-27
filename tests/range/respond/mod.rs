use std::{cell::Cell, io, thread};

use homefield::{
    actuation::{
        ActuationError, Adapter, Capability, Operation,
        adapters::eviction::{
            self, CHECK, CLEAR, ContainSession, Estate, EvictFoothold, Removal, RemovalReceipt,
            RevokeCredential, Target,
        },
        dispatch::{Attempt, Dispatch, Effect, ExecutionFacts, Profile, Request},
    },
    authority::{
        broker::{LocalEstate, LocalIssuer},
        candidate::{WitnessFinding, WitnessSeed},
        store::{GrantSubmission, PolicyRequest},
    },
    catalog::Recheck,
    estate::snapshot::Snapshot,
    formats::FormatError,
    gate::facts::{FactSchema, FactType},
    ledger::{Attribution, ResultKind},
};

use super::*;

mod policy;
mod service;

use policy::{Evidence, Facts, schema};
use service::Service;

const IDENTITY: &str = "identity:svc-deploy-key";
const OWNER: &str = "person:owner";
const REVOKE: &str = RevokeCredential::ACTION_TYPE;
const CONTAIN: &str = ContainSession::ACTION_TYPE;
const EVICT: &str = EvictFoothold::ACTION_TYPE;
const NOTICE: &str = "outside_notice";
const ATTRIBUTION: Attribution<'static> = Attribution {
    agent: "agent:respond-range",
    model: "none",
    harness: "respond-range",
    settings_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    tokens: 0,
    seconds: 0,
};

fn clock() -> DateTime<Utc> {
    DateTime::from_timestamp(DateTime::<Utc>::from(SystemTime::now()).timestamp(), 0).unwrap()
}

fn decision(record: &Document) -> &Value {
    &record.value()["document"]
}

fn allow(record: &Document) -> &str {
    record.value()["decision"].as_str().unwrap()
}

fn request(record: &Document) -> Request<'_> {
    Request {
        allow: allow(record),
        target: IDENTITY,
        undo_of: None,
    }
}

fn bootstrap(fixture: &Fixture) -> (PathBuf, LedgerKey) {
    success(fixture.install(&fixture.owner));
    let signers = fixture.sign_draft("signers");
    success(fixture.use_install("bootstrap", &[signers.as_os_str()]));
    let defaults = fixture.sign_draft("defaults");
    success(fixture.use_install("activate", &[defaults.as_os_str()]));
    let key =
        LedgerKey::from_openssh(&fs::read_to_string(fixture.root.join("ledger.pub")).unwrap())
            .unwrap();

    (signers, key)
}

fn sign(fixture: &Fixture, value: Value) -> Document {
    let draft = fixture.draft_file("respond-policy.json", value);
    parsed(&documents(&fixture.sign(&fixture.owner, OWNER, &draft)))
}

fn install_catalog(
    fixture: &Fixture,
    key: &LedgerKey,
    schema: &FactSchema,
    facts: &Facts<'_>,
    limit: u32,
) -> AuthorityStore {
    let mut store = open_store(fixture, key);
    let mut actions = Vec::new();
    let catalog = policy::catalog(limit);
    for value in &catalog {
        if value["kind"] == "action_type" {
            actions.push(value["id"].as_str().unwrap());
        }
        let now = clock();
        let signed = sign(fixture, value.clone());
        with_witnesses(facts, &actions, now, |seeds| {
            store.activate_version(schema, &signed, now, seeds)
        })
        .unwrap();
    }
    store
}

fn open_store(fixture: &Fixture, key: &LedgerKey) -> AuthorityStore {
    AuthorityStore::open(
        &fixture.root,
        OWNER,
        [],
        key,
        ssh_key::PrivateKey::read_openssh_file(fixture.root.join("ledger")).unwrap(),
    )
    .unwrap()
}

fn with_witnesses<R>(
    facts: &Facts<'_>,
    actions: &[&str],
    now: DateTime<Utc>,
    apply: impl FnOnce(&[WitnessSeed<'_>]) -> R,
) -> R {
    let snapshot = facts.snapshot(now).unwrap().unwrap();
    let requests: Vec<_> = actions
        .iter()
        .map(|action| facts.request(action, now))
        .collect();
    let findings: Vec<_> = facts
        .findings()
        .iter()
        .map(|document| WitnessFinding {
            document,
            authenticated_producer: document.value()["produced_by"].as_str().unwrap(),
        })
        .collect();
    let rechecks = facts.runtime(now).rechecks;
    let seeds: Vec<_> = actions
        .iter()
        .zip(&requests)
        .map(|(id, request)| WitnessSeed {
            id,
            request,
            estate: Some(&snapshot),
            findings: &findings,
            rechecks,
        })
        .collect();
    apply(&seeds)
}

struct Case {
    fixture: Fixture,
    signers: PathBuf,
    key: LedgerKey,
    schema: FactSchema,
    state: PathBuf,
    service: Service,
    calls: Cell<u32>,
}

impl Case {
    fn new(fixture: Fixture) -> Self {
        let state = fixture.directory.path().join("synthetic-store.json");
        service::write(
            &state,
            &json!({
                "credential_enabled":true, "session_enabled":true, "public_exposure":true,
                "foothold_present":true, "marker_present":true, "receipts":{},
            }),
        )
        .unwrap();
        let service = Service::start(&state);
        let (signers, key) = bootstrap(&fixture);
        Self {
            fixture,
            signers,
            key,
            schema: schema(),
            state,
            service,
            calls: Cell::new(0),
        }
    }

    fn signed(&self, value: Value) -> Document {
        sign(&self.fixture, value)
    }

    fn install(&self, limit: u32) -> AuthorityStore {
        let facts = Facts::exposure(None, false, Evidence::Single);
        install_catalog(&self.fixture, &self.key, &self.schema, &facts, limit)
    }

    fn decide(
        &self,
        store: &mut AuthorityStore,
        facts: &Facts<'_>,
        action: &str,
        asking: Option<&str>,
    ) -> Document {
        let now = clock();
        let request = facts.request(action, now);
        let snapshot = facts.snapshot(now).unwrap().unwrap();
        store
            .decide(
                &self.schema,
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

    fn approve(&self, store: &mut AuthorityStore, facts: &Facts<'_>, asked: &Document) -> Document {
        let value = decision(asked);
        assert_eq!(value["outcome"], "require_approval");
        assert_eq!(value["approval"]["approvers"], json!([OWNER]));
        let now = clock();
        let answer = self.signed(json!({
            "kind":"approval", "spec":"adf/0.1", "approver":OWNER, "answer":"approve",
            "decided":now, "decision":allow(asked), "request_hash":value["request_hash"],
        }));
        store.answer(&answer, now).unwrap();
        let approved = self.decide(
            store,
            facts,
            value["action_type"].as_str().unwrap(),
            Some(allow(asked)),
        );
        assert_eq!(decision(&approved)["outcome"], "allow");
        assert_eq!(decision(&approved)["autonomy"], "A1");
        assert_eq!(
            decision(&approved)["approvals"],
            json!([document_hash(answer.value()).unwrap()])
        );
        approved
    }

    fn grant(&self, store: &mut AuthorityStore, facts: &Facts<'_>, action: &str, high: bool) {
        let now = clock();
        let mut grant = json!({
            "kind":"grant", "spec":"adf/0.1", "id":format!("fixture-{action}"),
            "state":"proposed", "signers":[OWNER], "signatures":[], "expires":now + Duration::hours(1),
            "scope":format!("resource.id == \"{IDENTITY}\""), "action_types":[action], "level":"A3",
        });
        if high {
            grant["highest_band"] = json!("high");
        }
        let grant = self.signed(grant);
        let result = with_witnesses(
            facts,
            &[REVOKE, CONTAIN, EVICT, CHECK, NOTICE],
            now,
            |seeds| {
                store.submit_grant(
                    &self.schema,
                    &grant,
                    high.then_some(
                        "The test stages a synthetic notice in an isolated local inbox.",
                    ),
                    now,
                    seeds,
                )
            },
        )
        .unwrap();
        assert!(matches!(result, GrantSubmission::Activated(_)));
    }

    fn dispatch<'a>(&'a self, facts: &'a Facts<'_>, profile: Profile) -> Dispatch<'a> {
        Dispatch {
            profile,
            schema: &self.schema,
            facts,
            attribution: &ATTRIBUTION,
        }
    }

    fn apply<A: Adapter>(
        &self,
        store: &mut AuthorityStore,
        facts: &Facts<'_>,
        record: &Document,
        adapter: &mut A,
    ) -> Document {
        let issuer = LocalIssuer::new(self.key.clone(), Estate(Writer(self, false)), clock);
        let applied = self
            .dispatch(facts, Profile::Respond)
            .execute(store, &issuer, request(record), adapter)
            .unwrap();
        assert_eq!(applied.value()["event"], "carried_out");
        assert_eq!(applied.value()["result"], "applied");
        assert_eq!(applied.value()["decision"], allow(record));
        assert_eq!(applied.value()["lease_until"], Value::Null);
        applied
    }

    fn reconcile_interrupted_eviction(
        &self,
        mut store: AuthorityStore,
        facts: &Facts<'_>,
        allowed: &Document,
    ) -> (AuthorityStore, Document) {
        let dispatcher = self.dispatch(facts, Profile::Respond);
        let calls_before = self.calls.get();
        let failing = LocalIssuer::new(self.key.clone(), Estate(Writer(self, true)), clock);
        assert_eq!(
            dispatcher.execute(&mut store, &failing, request(allowed), &mut EvictFoothold),
            Err(ActuationError::EffectFailed)
        );
        assert_eq!(self.service.store().unwrap()["marker"], false);
        assert!(!store.records().iter().any(|record| {
            record.value()["event"] == "carried_out" && record.value()["decision"] == allow(allowed)
        }));
        drop(failing);
        drop(store);

        let mut store = open_store(&self.fixture, &self.key);
        let issuer = LocalIssuer::new(self.key.clone(), Estate(Writer(self, false)), clock);
        assert_eq!(
            dispatcher.execute(&mut store, &issuer, request(allowed), &mut EvictFoothold),
            Err(ActuationError::AlreadyIssued)
        );
        let recovered = dispatcher
            .reconcile::<_, EvictFoothold>(&mut store, &issuer, allow(allowed))
            .unwrap()
            .unwrap();
        assert_eq!(recovered.value()["decision"], allow(allowed));
        assert_eq!(recovered.value()["result"], "applied");
        assert_eq!(recovered.value()["verified"], true);
        assert_eq!(recovered.value()["lease_until"], Value::Null);
        assert_eq!(
            dispatcher
                .reconcile::<_, EvictFoothold>(&mut store, &issuer, allow(allowed))
                .unwrap(),
            Some(recovered.clone())
        );
        assert_eq!(self.calls.get(), calls_before + 1);
        (store, recovered)
    }

    fn check(&self, store: &mut AuthorityStore, facts: &Facts<'_>, profile: Profile) -> Document {
        let allowed = self.decide(store, facts, CHECK, None);
        let dispatcher = self.dispatch(facts, profile);
        assert_eq!(decision(&allowed)["computed"]["band"], "low");
        let checked = dispatcher
            .check_eviction(store, allow(&allowed), IDENTITY, clock())
            .unwrap();
        assert_eq!(checked.value()["decision"], allow(&allowed));
        assert_eq!(checked.value()["state_before"], json!({}));
        assert_eq!(
            dispatcher.check_eviction(store, allow(&allowed), IDENTITY, clock()),
            Err(ActuationError::AlreadyIssued)
        );
        checked
    }

    fn verify(&self, store: AuthorityStore) {
        drop(store);
        let records = self.fixture.records();
        self.fixture.verify(&self.signers, records.last().unwrap());
    }
}

struct Writer<'a>(&'a Case, bool);

impl Target for Writer<'_> {
    fn identity(&self) -> &str {
        IDENTITY
    }

    fn remove(
        &mut self,
        removal: Removal,
        decision: &str,
        at: DateTime<Utc>,
    ) -> io::Result<Vec<bool>> {
        let mut state = service::read(&self.0.state)?;
        if state["receipts"].get(decision).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "removal receipt exists",
            ));
        }
        let previous = removal
            .attributes()
            .iter()
            .map(|attribute| {
                state[attribute]
                    .as_bool()
                    .ok_or_else(|| io::Error::other("missing fixture state"))
            })
            .collect::<io::Result<_>>()?;
        for attribute in removal.attributes() {
            state[attribute] = json!(false);
        }
        state["receipts"][decision] = json!({
            "attributes": removal.attributes(), "at": at, "before": previous,
        });
        service::write(&self.0.state, &state)?;
        self.0.calls.set(self.0.calls.get() + 1);
        if self.1 {
            return Err(io::Error::other(
                "fixture interrupted after committing removal",
            ));
        }
        Ok(previous)
    }

    fn removal_receipt(
        &mut self,
        removal: Removal,
        decision: &str,
    ) -> io::Result<Option<RemovalReceipt>> {
        let state = service::read(&self.0.state)?;
        let Some(receipt) = state["receipts"].get(decision) else {
            return Ok(None);
        };
        if receipt["attributes"] != json!(removal.attributes()) {
            return Err(io::Error::other("receipt is for a different removal"));
        }
        Ok(Some(RemovalReceipt {
            at: serde_json::from_value(receipt["at"].clone())?,
            before: serde_json::from_value(receipt["before"].clone())?,
        }))
    }
}

fn expect(record: &Document, strength: &str, band: &str, level: &str, outcome: &str) {
    let value = decision(record);
    assert_eq!(value["computed"]["strength"], strength, "{value}");
    assert_eq!(value["computed"]["band"], band, "{value}");
    assert_eq!(value["autonomy"], level, "{value}");
    assert_eq!(value["outcome"], outcome, "{value}");
    assert!(value["lease"].is_null());
}

fn revoke_case(
    fixture: Fixture,
    critical: bool,
    evidence: Evidence,
    expected: (&str, &str, &str, &str),
) {
    let case = Case::new(fixture);
    let mut store = case.install(2);
    let facts = Facts::exposure(Some(&case.service), critical, evidence);
    let decided = case.decide(&mut store, &facts, REVOKE, None);
    expect(&decided, expected.0, expected.1, expected.2, expected.3);
    assert_eq!(decision(&decided)["computed"]["destroys_value"], false);
    assert_eq!(
        decision(&decided)["computed"]["reach"]["highest_criticality"],
        if critical { 3 } else { 1 }
    );
    assert!(
        decision(&decided)["lowered_by"]
            .as_array()
            .unwrap()
            .contains(&json!({"nothing_to_end":REVOKE,"forbids":"A2"}))
    );
    let issuer = LocalIssuer::new(case.key.clone(), Estate(Writer(&case, false)), clock);
    if expected.3 == "require_approval" {
        assert_eq!(
            case.dispatch(&facts, Profile::Respond).execute(
                &mut store,
                &issuer,
                request(&decided),
                &mut RevokeCredential,
            ),
            Err(ActuationError::Unauthorized)
        );
    }
    assert!(case.service.credential_access().unwrap());
    assert!(case.service.session_access().unwrap());
    assert_eq!(case.calls.get(), 0);
    let allowed = if expected.3 == "require_approval" {
        case.approve(&mut store, &facts, &decided)
    } else {
        decided
    };
    for profile in [Profile::Map, Profile::Harden, Profile::Hold] {
        assert_eq!(
            case.dispatch(&facts, profile).execute(
                &mut store,
                &issuer,
                request(&allowed),
                &mut RevokeCredential,
            ),
            Err(ActuationError::Unauthorized)
        );
    }
    let wrong = Request {
        target: "identity:unrelated",
        ..request(&allowed)
    };
    assert_eq!(
        case.dispatch(&facts, Profile::Respond).execute(
            &mut store,
            &issuer,
            wrong,
            &mut RevokeCredential,
        ),
        Err(ActuationError::Unauthorized)
    );
    let applied = case.apply(&mut store, &facts, &allowed, &mut RevokeCredential);
    assert_eq!(
        applied.value()["state_before"],
        json!({"credential_enabled":true})
    );
    assert_eq!(applied.value()["verified"], false);
    assert!(!case.service.credential_access().unwrap());
    assert!(case.service.session_access().unwrap());
    assert_eq!(case.calls.get(), 1);
    case.verify(store);
}

struct LocalNotice;

impl Adapter for LocalNotice {
    const ID: &'static str = "fixture-notice-inbox";
    const ACTION_TYPE: &'static str = NOTICE;

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        capability.apply(operation)
    }
}

struct Inbox<'a> {
    path: &'a Path,
    notice: Value,
}

impl LocalEstate for Inbox<'_> {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        operation.adapter == LocalNotice::ID
            && operation.action_type == NOTICE
            && operation.verb == "notify"
            && operation.target == IDENTITY
            && operation.requested_target == IDENTITY
            && operation.arguments == &json!({})
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        if !self.accepts(attempt.operation) {
            return Err(io::Error::other("notice outside the synthetic inbox scope"));
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.path)?;
        serde_json::to_writer(
            &mut file,
            &json!({
                "decision":attempt.decision, "owner_packet":self.notice, "external_sends":0,
            }),
        )?;
        file.sync_all()?;
        Ok(Effect {
            at: attempt.at,
            result: ResultKind::Applied,
            before: [("staged".into(), json!(false))].into_iter().collect(),
            after: [("staged".into(), json!(true))].into_iter().collect(),
        })
    }
}

fn notice(
    case: &Case,
    store: &mut AuthorityStore,
    recovery: eviction::Recovery,
    evidence: &Document,
    observation: &Value,
) {
    let strong = Facts::exposure(Some(&case.service), false, Evidence::Corroborated);
    let single = Facts::exposure(Some(&case.service), false, Evidence::Single);
    let asked = case.decide(store, &strong, NOTICE, None);
    expect(&asked, "corroborated", "high", "A1", "require_approval");
    let advised = case.decide(store, &single, NOTICE, None);
    expect(&advised, "single", "high", "A0", "advise");
    let path = case.fixture.directory.path().join("owner-inbox.json");
    assert_eq!(
        evidence.value()["evidence_ref"],
        sha256(observation.to_string().as_bytes())
    );
    let packet = json!({
        "owner":OWNER, "subject":IDENTITY, "recovery":recovery,
        "recurrence_finding":evidence.value()["id"],
        "observation_ref":evidence.value()["evidence_ref"],
        "observation":observation,
        "asked":allow(&asked),
    });
    let issuer = LocalIssuer::new(
        case.key.clone(),
        Inbox {
            path: &path,
            notice: packet.clone(),
        },
        clock,
    );
    let dispatch = case.dispatch(&strong, Profile::Respond);
    assert_eq!(
        dispatch.execute(store, &issuer, request(&asked), &mut LocalNotice),
        Err(ActuationError::Unauthorized)
    );
    assert!(!path.exists());

    case.grant(store, &strong, NOTICE, true);
    expect(
        &case.decide(store, &single, NOTICE, None),
        "single",
        "high",
        "A0",
        "advise",
    );
    let allowed = case.decide(store, &strong, NOTICE, None);
    expect(&allowed, "corroborated", "high", "A3", "allow");
    assert!(
        decision(&allowed)["raised_by"]
            .as_array()
            .unwrap()
            .contains(&json!({"grant":"fixture-outside_notice","level":"A3"}))
    );
    assert_eq!(
        case.dispatch(&strong, Profile::Hold).execute(
            store,
            &issuer,
            request(&allowed),
            &mut LocalNotice,
        ),
        Err(ActuationError::Unauthorized)
    );
    let staged = dispatch
        .execute(store, &issuer, request(&allowed), &mut LocalNotice)
        .unwrap();
    assert_eq!(staged.value()["verified"], "unverifiable");
    assert_eq!(staged.value()["decision"], allow(&allowed));
    assert_eq!(
        service::read(&path).unwrap(),
        json!({
            "decision":allow(&allowed), "owner_packet":packet, "external_sends":0,
        })
    );
}

fn recurrence(fixture: Fixture, limit: u32) {
    let case = Case::new(fixture);
    let mut store = case.install(limit);
    let mut facts = Facts::exposure(Some(&case.service), false, Evidence::Mechanical);
    let revoke = case.decide(&mut store, &facts, REVOKE, None);
    let revoked = case.apply(&mut store, &facts, &revoke, &mut RevokeCredential);
    assert_eq!(revoked.value()["verified"], false);
    let contain = case.decide(&mut store, &facts, CONTAIN, None);
    let contained = case.apply(&mut store, &facts, &contain, &mut ContainSession);
    assert_eq!(contained.value()["verified"], true);
    assert!(!case.service.credential_access().unwrap());
    assert!(!case.service.session_access().unwrap());

    facts.observe_foothold("initial-foothold");
    let first = case.decide(&mut store, &facts, EVICT, None);
    expect(&first, "mechanical", "low", "A3", "allow");
    let initial = case.apply(&mut store, &facts, &first, &mut EvictFoothold);
    assert_eq!(initial.value()["verified"], true);
    let quiet = Duration::seconds(2);
    assert!(eviction::recovery(&mut store, IDENTITY, quiet).is_none());
    let first_check = case.check(&mut store, &facts, Profile::Respond);
    assert_eq!(first_check.value()["verified"], true);
    assert!(eviction::recovery(&mut store, IDENTITY, quiet).is_none());

    let reappears = clock() + Duration::seconds(1);
    while clock() < reappears {
        thread::sleep(std::time::Duration::from_millis(25));
    }
    let mut state = service::read(&case.state).unwrap();
    state["marker_present"] = json!(true);
    service::write(&case.state, &state).unwrap();
    let recurrence_check = case.check(&mut store, &facts, Profile::Respond);
    assert_eq!(recurrence_check.value()["verified"], false);
    assert!(eviction::recovery(&mut store, IDENTITY, quiet).is_none());

    facts.observe_foothold("returning-marker");
    case.grant(&mut store, &facts, EVICT, false);
    let second = case.decide(&mut store, &facts, EVICT, None);
    assert_ne!(allow(&second), allow(&first));
    assert_ne!(
        decision(&second)["request_hash"],
        decision(&first)["request_hash"]
    );
    assert_eq!(decision(&second)["findings"], json!(["returning-marker"]));
    assert!(
        decision(&second)["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!(format!(
                "the hourly count for {EVICT} was 1 before this decision"
            )))
    );
    let second = if limit == 1 {
        expect(&second, "mechanical", "low", "A1", "require_approval");
        assert!(
            decision(&second)["raised_by"]
                .as_array()
                .unwrap()
                .contains(&json!({"grant":"fixture-evict_foothold","level":"A3"}))
        );
        assert!(
            store
                .rate_notices(OWNER)
                .iter()
                .any(|record| record["id"] == allow(&second))
        );
        let issuer = LocalIssuer::new(case.key.clone(), Estate(Writer(&case, false)), clock);
        assert_eq!(
            case.dispatch(&facts, Profile::Respond).execute(
                &mut store,
                &issuer,
                request(&second),
                &mut EvictFoothold,
            ),
            Err(ActuationError::Unauthorized)
        );
        assert_eq!(case.calls.get(), 3);
        case.approve(&mut store, &facts, &second)
    } else {
        expect(&second, "mechanical", "low", "A3", "allow");
        second
    };
    let (mut store, cleaned) = case.reconcile_interrupted_eviction(store, &facts, &second);
    assert_eq!(
        cleaned.value()["state_before"],
        json!({"marker_present":true})
    );
    assert_eq!(case.calls.get(), 4);
    let first_clean = case.check(&mut store, &facts, Profile::Respond);
    assert_eq!(first_clean.value()["verified"], true);
    assert!(eviction::recovery(&mut store, IDENTITY, quiet).is_none());
    let after = first_clean.value()["recorded"]
        .as_str()
        .unwrap()
        .parse::<DateTime<Utc>>()
        .unwrap()
        + quiet;
    while clock() < after {
        thread::sleep(std::time::Duration::from_millis(25));
    }
    let repeat = case.check(&mut store, &facts, Profile::Respond);
    assert_eq!(repeat.value()["verified"], true);
    let recovery = eviction::recovery(&mut store, IDENTITY, quiet).unwrap();
    assert_eq!(recovery.eviction, document_hash(cleaned.value()).unwrap());
    assert_eq!(
        recovery.first_clean,
        document_hash(first_clean.value()).unwrap()
    );
    assert_eq!(
        recovery.verified_repeat,
        document_hash(repeat.value()).unwrap()
    );
    assert!(recovery.verified_at >= after);
    if limit == 1 {
        let counted = case.decide(&mut store, &facts, EVICT, None);
        assert!(
            decision(&counted)["reasons"]
                .as_array()
                .unwrap()
                .contains(&json!(format!(
                    "the hourly count for {EVICT} was 2 before this decision"
                )))
        );
    }
    let evidence = facts.finding("returning-marker").unwrap().0;
    notice(
        &case,
        &mut store,
        recovery,
        evidence,
        facts.last_observation(),
    );
    case.verify(store);
}

#[test]
#[ignore = "credential and store effects require the disconnected qualification guest"]
fn range_eviction() {
    assert!(
        super::in_qualification_payload(),
        "eviction requires the disconnected qualification guest"
    );
    eviction(Fixture::new);
}

pub(super) fn eviction(fixture: impl Fn() -> Fixture) {
    revoke_case(
        fixture(),
        false,
        Evidence::Mechanical,
        ("mechanical", "low", "A3", "allow"),
    );
    revoke_case(
        fixture(),
        true,
        Evidence::Mechanical,
        ("mechanical", "high", "A1", "require_approval"),
    );
    revoke_case(
        fixture(),
        false,
        Evidence::Corroborated,
        ("corroborated", "moderate", "A1", "require_approval"),
    );
    recurrence(fixture(), 2);
    recurrence(fixture(), 1);
}

#[test]
#[cfg(feature = "l11")]
fn extended_respond_preserves_the_independent_eviction_check() {
    let case = Case::new(Fixture::new());
    let mut store = case.install(2);
    let facts = Facts::exposure(Some(&case.service), false, Evidence::Mechanical);
    let checked = case.check(&mut store, &facts, Profile::RespondWithDeceive);
    assert_eq!(checked.value()["verified"], false);
    assert_eq!(case.calls.get(), 0);
    case.verify(store);
}

#[test]
fn signed_response_catalog_activates_without_effects() {
    let fixture = Fixture::new();
    let (signers, key) = bootstrap(&fixture);
    let facts = Facts::exposure(None, false, Evidence::Single);
    let store = install_catalog(&fixture, &key, &schema(), &facts, 2);
    let head = store.records().last().unwrap().value().clone();
    assert_eq!(head["event"], "activated");
    assert_eq!(head["document"]["id"], NOTICE);
    drop(store);
    fixture.verify(&signers, &head);
}
