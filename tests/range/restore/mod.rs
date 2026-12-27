use std::{
    cell::Cell,
    io::{self, Read},
    os::unix::net::UnixStream,
    thread,
};

use homefield::{
    actuation::{
        ActuationError, Adapter,
        dispatch::{Dispatch, ExecutionFacts, Profile, Request},
        restore::{ImageEstate, ImageTarget, ReapplySnapshot, Rebuild},
    },
    authority::{
        broker::LocalIssuer,
        candidate::{WitnessFinding, WitnessSeed},
        store::{GrantSubmission, PolicyRequest},
    },
    estate::snapshot::Snapshot,
    formats::{FormatError, Kind, Problem},
    gate::facts::{FactSchema, FactType},
    ledger::Attribution,
    properties::{AssetResult, CheckResult, Scheduler},
};

use super::*;

const OWNER: &str = "person:owner";
const CANARY: &str = "host:restore-canary";
const FOLLOWER: &str = "host:restore-follower";
const PROPERTY: &str = "managed-workload";
const REBUILD: &str = Rebuild::ACTION_TYPE;
const UNDO: &str = ReapplySnapshot::ACTION_TYPE;
const ATTRIBUTION: Attribution<'static> = Attribution {
    agent: "agent:restore-rehearsal",
    model: "none",
    harness: "restore-range",
    settings_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    tokens: 0,
    seconds: 0,
};

struct Image {
    digest: &'static str,
    bytes: &'static [u8],
}

// Fixed identities computed independently from the fixture's exact bytes.
const ORIGINAL: Image = Image {
    digest: "sha256:c417f588b463be9f87032d710125d2b99a963556d8a8ac38189301efd11a1f4b",
    bytes: br#"{"managed":true,"service":"healthy","volatile":["session"]}"#,
};
const RETAINED: Image = Image {
    digest: "sha256:d43debe8ecd0dc33f4860c8e0d384bba7ad557a158ee84d4cb355da9d2ff74cc",
    bytes: br#"{"managed":true,"service":"healthy","volatile":[]}"#,
};
const BAD: Image = Image {
    digest: "sha256:57bc56fe4c1922d748b29912e987846eb36e1a7691335bfba9e82ca76b951394",
    bytes: br#"{"managed":true,"service":"unhealthy","volatile":[]}"#,
};
const DRIFTED: Image = Image {
    digest: "sha256:5ca1ee232c187bcff3cb84b7c6a386260da478a8305c642aa5e0efbfe6cc107f",
    bytes: br#"{"managed":false,"service":"healthy","volatile":["session"]}"#,
};
const REPAIRED: Image = Image {
    digest: "sha256:67faa33fcd099870798830fd22cd13e52053a0fed9c6d554b480987a7caaf789",
    bytes: br#"{"managed":true,"service":"healthy","volatile":[],"revision":2}"#,
};

fn clock() -> DateTime<Utc> {
    DateTime::from_timestamp(DateTime::<Utc>::from(SystemTime::now()).timestamp(), 0).unwrap()
}

fn measure(path: &Path) -> io::Result<String> {
    Ok(sha256(&fs::read(path)?))
}

fn state(bytes: &[u8]) -> io::Result<Value> {
    Ok(serde_json::from_slice(bytes)?)
}

// A separate observer reads the workload response over a local socket. The
// response carries no effect receipt or expected image identity.
fn healthy(path: &Path) -> io::Result<bool> {
    let (mut listener, mut workload) = UnixStream::pair()?;
    let mut response = String::new();
    thread::scope(|scope| {
        let service = scope.spawn(move || -> io::Result<()> {
            let config = state(&fs::read(path)?)?;
            let body = if config["service"] == "healthy" {
                b"ok".as_slice()
            } else {
                b"unavailable".as_slice()
            };
            workload.write_all(body)
        });
        listener.read_to_string(&mut response)?;
        service.join().unwrap()
    })?;
    Ok(response == "ok")
}

struct Host<'a> {
    subject: &'static str,
    disk: &'a Path,
    image: &'a Path,
    writes: &'a Cell<u32>,
}

impl ImageTarget for Host<'_> {
    fn subject(&self) -> &str {
        self.subject
    }

    fn read_image(&mut self, _: &str) -> io::Result<Vec<u8>> {
        fs::read(self.image)
    }

    fn replace_if_current(&mut self, expected: &str, image: &[u8]) -> io::Result<u64> {
        // The fixture has one writer. The read-only probe sees either the
        // whole old disk or the whole new disk across the atomic rename.
        let before = fs::read(self.disk)?;
        if sha256(&before) != expected || state(image)?["volatile"] != json!([]) {
            return Err(io::Error::other(
                "disk changed or image contains live state",
            ));
        }
        let lost = state(&before)?["volatile"].as_array().unwrap().len() as u64;
        let mut pending = tempfile::NamedTempFile::new_in(self.disk.parent().unwrap())?;
        pending.write_all(image)?;
        pending.persist(self.disk)?;
        self.writes.set(self.writes.get() + 1);
        Ok(lost)
    }
}

struct Facts<'a> {
    disk: &'a Path,
    forensic: &'a Path,
    intended: &'a Image,
    prior: &'a Image,
    retained: Option<&'a Image>,
    findings: &'a [Document],
}

impl Facts<'_> {
    fn assets(&self, now: DateTime<Utc>) -> io::Result<Vec<Value>> {
        let asset = |id: &str, kind, facts| {
            json!({
                "kind":"asset", "spec":"adf/0.1", "id":id, "type":kind, "owner":OWNER,
                "criticality":0, "depends_on":[], "dependents":[], "tags":["lab"],
                "reachable_by":[], "shared_writable":false, "source":"source:edr",
                "confirmed":now, "fresh_for":"24h", "facts":facts,
            })
        };
        let fact = |name, value| {
            json!({
                "name":name, "value":value, "source":"source:edr", "confirmed":now, "fresh_for":"24h",
            })
        };
        let disk = fs::read(self.disk)?;
        let verified_preparation = self.retained.is_some_and(|retained| {
            measure(self.forensic).is_ok_and(|actual| actual == retained.digest)
        });
        let mut assets = vec![
            asset(
                CANARY,
                "server",
                json!([
                    fact("image_verified", sha256(&disk) == self.intended.digest),
                    fact("service_healthy", healthy(self.disk)?),
                    fact("managed", state(&disk)?["managed"] == true),
                    fact("forensic_image_verified", verified_preparation),
                ]),
            ),
            asset("source:edr", "source", json!([])),
            asset("source:proxy", "source", json!([])),
        ];
        let images = BTreeMap::from([
            (self.prior.digest, self.prior),
            (self.intended.digest, self.intended),
            (RETAINED.digest, &RETAINED),
        ]);
        assets.extend(images.keys().map(|id| asset(id, "data", json!([]))));
        Ok(assets)
    }

    fn request(&self, action: &str, now: DateTime<Utc>) -> Document {
        let findings: Vec<_> = self.findings.iter().map(|doc| &doc.value()["id"]).collect();
        parsed(&json!({
            "kind":"action_request", "spec":"adf/0.1", "action_type":action, "target":CANARY,
            "arguments":{"snapshot_digest":self.prior.digest, "image_digest":self.intended.digest},
            "findings":findings, "requested_by":OWNER, "requested":now,
        }))
    }
}

impl ExecutionFacts for Facts<'_> {
    fn runtime(&self, _: DateTime<Utc>) -> RuntimeSnapshot<'_> {
        RuntimeSnapshot {
            pause: Some(false),
            hourly_count: None,
            ledger_writable: true,
            rechecks: &EMPTY_RECHECKS,
        }
    }

    fn snapshot(&self, now: DateTime<Utc>) -> Result<Option<Snapshot>, FormatError> {
        let assets = self.assets(now).map_err(|error| FormatError {
            kind: Some(Kind::Asset),
            field: String::new(),
            problem: Problem::Invalid,
            message: error.to_string(),
        })?;
        Snapshot::new(assets.iter().map(parsed)).map(Some)
    }

    fn finding(&self, id: &str) -> Option<(&Document, &str)> {
        self.findings
            .iter()
            .find(|doc| doc.value()["id"] == id)
            .map(|doc| (doc, doc.value()["produced_by"].as_str().unwrap()))
    }
}

static EMPTY_RECHECKS: BTreeMap<String, homefield::catalog::Recheck> = BTreeMap::new();

fn finding(id: &str, producer: &str, source: &str) -> Document {
    parsed(&json!({
        "kind":"finding", "spec":"adf/0.1", "id":id, "class":"host.intrusion",
        "subject":CANARY, "assets":[], "property":null, "produced_by":producer,
        "sources":[source], "observed":clock(), "evidence_ref":ORIGINAL.digest,
    }))
}

fn signed(fixture: &Fixture, doc: Value) -> Document {
    let draft = fixture.draft_file("restore-policy.json", doc);
    parsed(&documents(&fixture.sign(&fixture.owner, OWNER, &draft)))
}

fn decision(record: &Document) -> &Value {
    &record.value()["document"]
}

fn hash(record: &Document) -> &str {
    record.value()["decision"].as_str().unwrap()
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
    let snapshot = facts.snapshot(now).unwrap();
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
            || Ok(snapshot.as_ref()),
            |id| facts.finding(id),
        )
        .unwrap()
}

fn allow_a1(
    fixture: &Fixture,
    store: &mut AuthorityStore,
    schema: &FactSchema,
    facts: &Facts<'_>,
    action: &str,
) -> Document {
    let ask = decide(store, schema, facts, action, None);
    assert_eq!(decision(&ask)["outcome"], "require_approval");
    assert_eq!(decision(&ask)["approval"]["approvers"], json!([OWNER]));
    let now = clock();
    let answer = signed(
        fixture,
        json!({
            "kind":"approval", "spec":"adf/0.1", "approver":OWNER, "answer":"approve",
            "decided":now, "decision":hash(&ask), "request_hash":decision(&ask)["request_hash"],
        }),
    );
    store.answer(&answer, now).unwrap();
    let allow = decide(store, schema, facts, action, Some(hash(&ask)));
    assert_eq!(decision(&allow)["outcome"], "allow");
    assert_eq!(decision(&allow)["autonomy"], "A1");
    assert_eq!(
        decision(&allow)["approvals"],
        json!([document_hash(answer.value()).unwrap()])
    );
    allow
}

fn check_matrix(
    fixture: &Fixture,
    store: &mut AuthorityStore,
    schema: &FactSchema,
    facts: &Facts<'_>,
) {
    let single = Facts {
        findings: &facts.findings[..1],
        ..*facts
    };
    let advised = decide(store, schema, &single, REBUILD, None);
    assert_eq!(decision(&advised)["computed"]["strength"], "single");
    assert_eq!(decision(&advised)["computed"]["band"], "high");
    assert_eq!(decision(&advised)["autonomy"], "A0");
    assert_eq!(decision(&advised)["outcome"], "advise");

    let baseline = decide(store, schema, facts, REBUILD, None);
    let inputs = &decision(&baseline)["computed"];
    assert_eq!(inputs["strength"], "corroborated");
    assert_eq!(inputs["band"], "high");
    assert_eq!(inputs["reversibility"]["restore"], "none");

    let check = |result: &Document, level, outcome| {
        assert_eq!(&decision(result)["computed"], inputs);
        assert_eq!(decision(result)["autonomy"], level);
        assert_eq!(decision(result)["outcome"], outcome);
    };
    check(&baseline, "A1", "require_approval");
    let now = clock();
    let snapshot = facts.snapshot(now).unwrap();
    let requests = [REBUILD, UNDO].map(|action| facts.request(action, now));
    let witnesses: Vec<_> = facts
        .findings
        .iter()
        .map(|doc| WitnessFinding {
            document: doc,
            authenticated_producer: doc.value()["produced_by"].as_str().unwrap(),
        })
        .collect();
    let seeds = requests.each_ref().map(|request| WitnessSeed {
        id: request.value()["action_type"].as_str().unwrap(),
        request,
        estate: snapshot.as_ref(),
        findings: &witnesses,
        rechecks: &EMPTY_RECHECKS,
    });
    for (id, high, level, outcome) in [
        ("omitted-high", false, "A1", "require_approval"),
        ("explicit-high", true, "A3", "allow"),
    ] {
        let mut grant = json!({
            "kind":"grant", "spec":"adf/0.1", "id":id, "state":"proposed",
            "signers":[OWNER], "signatures":[], "expires":now + Duration::hours(1),
            "scope":format!("resource.id == \"{CANARY}\""), "action_types":[REBUILD], "level":"A3",
        });
        if high {
            grant["highest_band"] = json!("high");
        }
        assert!(matches!(
            store
                .submit_grant(
                    schema,
                    &signed(fixture, grant),
                    high.then_some("A rebuild permanently loses synthetic live session state."),
                    now,
                    &seeds
                )
                .unwrap(),
            GrantSubmission::Activated(_)
        ));
        check(&decide(store, schema, facts, REBUILD, None), level, outcome);
    }
    store.restrict(
        "rebuild-ceiling",
        json!({"lock":{"id":"rebuild-ceiling","highest":"A1","scope":format!("resource.id == \"{CANARY}\"")}}),
        OWNER,
        clock(),
    ).unwrap();
    check(
        &decide(store, schema, facts, REBUILD, None),
        "A1",
        "require_approval",
    );
}

#[test]
fn restore_authority_matrix() {
    rehearse(Fixture::new(), false);
}

#[test]
#[ignore = "requires admission by the disconnected disposable range runner"]
fn range_restore_rehearsal() {
    rehearse(Fixture::new(), true);
}

pub(super) fn rehearse(f: Fixture, disposable_effects: bool) {
    let tmp = f.directory.path();
    let (disk, follower, image, forensic, stage) = (
        tmp.join("canary.json"),
        tmp.join(format!("{}.json", FOLLOWER.trim_start_matches("host:"))),
        tmp.join("restore.img"),
        tmp.join("forensic.img"),
        tmp.join("stage.json"),
    );
    for fixture in [&ORIGINAL, &RETAINED, &BAD, &DRIFTED, &REPAIRED] {
        assert_eq!(sha256(fixture.bytes), fixture.digest);
    }
    fs::write(&disk, ORIGINAL.bytes).unwrap();
    fs::write(&follower, DRIFTED.bytes).unwrap();
    fs::write(&image, RETAINED.bytes).unwrap();
    assert_eq!(measure(&disk).unwrap(), ORIGINAL.digest);
    assert_eq!(measure(&image).unwrap(), RETAINED.digest);
    let schema = FactSchema::new([
        ("management_internet_reachable", FactType::Bool),
        ("forensic_image_verified", FactType::Bool),
        ("image_verified", FactType::Bool),
        ("service_healthy", FactType::Bool),
        ("managed", FactType::Bool),
    ])
    .unwrap();

    success(f.install(&f.owner));
    let first = f.sign_draft("signers");
    success(f.use_install("bootstrap", &[first.as_os_str()]));
    let defaults = f.sign_draft("defaults");
    success(f.use_install("activate", &[defaults.as_os_str()]));
    let key =
        LedgerKey::from_openssh(&fs::read_to_string(f.root.join("ledger.pub")).unwrap()).unwrap();
    let mut store = AuthorityStore::open(
        &f.root,
        OWNER,
        [],
        &key,
        ssh_key::PrivateKey::read_openssh_file(f.root.join("ledger")).unwrap(),
    )
    .unwrap();
    let findings = [
        finding("host-edr", "rule:edr", "source:edr"),
        finding("host-proxy", "agent:proxy-reader", "source:proxy"),
    ];
    let baseline = Facts {
        disk: &disk,
        forensic: &forensic,
        intended: &RETAINED,
        prior: &ORIGINAL,
        retained: None,
        findings: &findings,
    };
    let now = clock();
    let snapshot = baseline.snapshot(now).unwrap();
    let requests = [REBUILD, UNDO].map(|action| baseline.request(action, now));
    let evidence = findings.each_ref().map(|doc| WitnessFinding {
        document: doc,
        authenticated_producer: doc.value()["produced_by"].as_str().unwrap(),
    });
    let seeds = requests.each_ref().map(|request| WitnessSeed {
        id: request.value()["action_type"].as_str().unwrap(),
        request,
        estate: snapshot.as_ref(),
        findings: &evidence,
        rechecks: &EMPTY_RECHECKS,
    });
    let catalog: Vec<Value> = serde_yaml_ng::from_str(include_str!("catalog.yaml")).unwrap();
    for entry in catalog {
        let doc = signed(&f, entry);
        store
            .activate_version(&schema, &doc, clock(), &seeds)
            .unwrap();
    }
    check_matrix(&f, &mut store, &schema, &baseline);

    let property_clock = Cell::new(clock());
    let inventory = EstateStore::open(tmp.join("observations")).unwrap();
    let mut properties = Scheduler::open(&tmp.join("properties"), "source:edr", || {
        property_clock.get()
    })
    .unwrap();
    let mut check_property = |store: &AuthorityStore, facts: &Facts<'_>, expected| {
        let now = property_clock.get();
        inventory
            .import(
                &json!({"format":1, "observed":now, "assets":facts.assets(now).unwrap()})
                    .to_string(),
            )
            .unwrap();
        assert_eq!(properties.tick(store, &schema, &inventory).unwrap(), 1);
        let report = properties.last_report(PROPERTY).unwrap();
        assert_eq!(report.assets[CANARY], AssetResult::Checked(expected));
        property_clock.set(now + Duration::seconds(1));
        report.version.clone()
    };
    let original_property = check_property(&store, &baseline, CheckResult::Passed);
    if !disposable_effects {
        return;
    }
    let writes = Cell::new(0);
    let writer = |path| Host {
        subject: CANARY,
        disk: &disk,
        image: path,
        writes: &writes,
    };
    let dispatch = |facts, profile| Dispatch {
        profile,
        schema: &schema,
        facts,
        attribution: &ATTRIBUTION,
    };
    let request = |allow, undo_of| Request {
        allow,
        target: CANARY,
        undo_of,
    };

    let baseline_service = dispatch(&baseline, Profile::Respond);
    let allow = allow_a1(&f, &mut store, &schema, &baseline, REBUILD);
    let expires: DateTime<Utc> = decision(&allow)["valid_until"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let estate = || ImageEstate::rebuild(writer(&image), ORIGINAL.digest, RETAINED.digest);
    let expired = LocalIssuer::new(key.clone(), estate(), move || expires);
    assert_eq!(
        baseline_service.execute(
            &mut store,
            &expired,
            request(hash(&allow), None),
            &mut Rebuild::default()
        ),
        Err(ActuationError::Expired)
    );

    // The request still resolves in inventory when the image store loses or
    // replaces the actual file. Neither case may reach the target writer.
    fs::remove_file(&image).unwrap();
    let issuer = LocalIssuer::new(key.clone(), estate(), clock);
    assert_eq!(
        baseline_service.execute(
            &mut store,
            &issuer,
            request(hash(&allow), None),
            &mut Rebuild::default()
        ),
        Err(ActuationError::EffectFailed)
    );
    fs::write(&image, BAD.bytes).unwrap();
    let allow = allow_a1(&f, &mut store, &schema, &baseline, REBUILD);
    assert_eq!(
        baseline_service.execute(
            &mut store,
            &issuer,
            request(hash(&allow), None),
            &mut Rebuild::default()
        ),
        Err(ActuationError::EffectFailed)
    );
    fs::write(&image, RETAINED.bytes).unwrap();

    // Drift at the target also stops the replacement, even with a good image.
    let allow = allow_a1(&f, &mut store, &schema, &baseline, REBUILD);
    fs::write(&disk, DRIFTED.bytes).unwrap();
    assert_eq!(
        baseline_service.execute(
            &mut store,
            &issuer,
            request(hash(&allow), None),
            &mut Rebuild::default()
        ),
        Err(ActuationError::EffectFailed)
    );
    assert_eq!(measure(&disk).unwrap(), DRIFTED.digest);
    assert_eq!(writes.get(), 0);
    fs::write(&disk, ORIGINAL.bytes).unwrap();

    let allow = allow_a1(&f, &mut store, &schema, &baseline, REBUILD);
    for profile in [Profile::Map, Profile::Harden, Profile::Hold] {
        assert_eq!(
            dispatch(&baseline, profile).execute(
                &mut store,
                &issuer,
                request(hash(&allow), None),
                &mut Rebuild::default()
            ),
            Err(ActuationError::Unauthorized)
        );
    }
    assert_eq!(writes.get(), 0);
    let done = baseline_service
        .execute(
            &mut store,
            &issuer,
            request(hash(&allow), None),
            &mut Rebuild::default(),
        )
        .unwrap();
    assert_eq!(done.value()["verified"], true);
    assert_eq!(done.value()["state_before"]["volatile_entries"], 1);
    assert_eq!(measure(&disk).unwrap(), RETAINED.digest);
    assert_eq!(
        state(&fs::read(&disk).unwrap()).unwrap()["volatile"],
        json!([])
    );
    assert!(healthy(&disk).unwrap());
    assert_eq!(
        check_property(&store, &baseline, CheckResult::Passed),
        original_property
    );
    assert_eq!(
        baseline_service.execute(
            &mut store,
            &issuer,
            request(hash(&allow), None),
            &mut Rebuild::default()
        ),
        Err(ActuationError::AlreadyIssued)
    );
    assert_eq!(writes.get(), 1);

    // Recreate the canary from its original disposable snapshot. Retain
    // persistent state separately and rehearse recovery after a failed boot.
    fs::write(&disk, ORIGINAL.bytes).unwrap();
    fs::write(&forensic, RETAINED.bytes).unwrap();
    fs::write(&image, BAD.bytes).unwrap();
    assert_eq!(measure(&forensic).unwrap(), RETAINED.digest);
    let prepared = Facts {
        intended: &BAD,
        retained: Some(&RETAINED),
        ..baseline
    };
    let approved = allow_a1(&f, &mut store, &schema, &prepared, REBUILD);
    assert_eq!(
        decision(&approved)["computed"]["reversibility"]["restore"],
        "partial"
    );
    assert_eq!(decision(&approved)["computed"]["band"], "moderate");
    let issuer = LocalIssuer::new(
        key.clone(),
        ImageEstate::rebuild(writer(&image), ORIGINAL.digest, BAD.digest),
        clock,
    );
    let boot = dispatch(&prepared, Profile::Respond)
        .execute(
            &mut store,
            &issuer,
            request(hash(&approved), None),
            &mut Rebuild::default(),
        )
        .unwrap();
    let started: DateTime<Utc> = boot.value()["recorded"].as_str().unwrap().parse().unwrap();
    let window: DateTime<Utc> = boot.value()["undo"]["window_until"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(window - started, Duration::minutes(2));
    assert_eq!(boot.value()["state_before"]["volatile_entries"], 1);
    assert_eq!(measure(&disk).unwrap(), BAD.digest);
    assert!(!healthy(&disk).unwrap());
    assert_eq!(boot.value()["verified"], false);
    assert_eq!(
        check_property(&store, &prepared, CheckResult::Failed),
        original_property
    );

    // Prepare a corrected image on a separate scratch disk. The failed
    // canary blocks rollout, even though its image digest is exactly right.
    fs::copy(&disk, &stage).unwrap();
    assert_eq!(measure(&stage).unwrap(), BAD.digest);
    fs::write(&stage, REPAIRED.bytes).unwrap();
    assert_eq!(measure(&stage).unwrap(), REPAIRED.digest);
    assert!(healthy(&stage).unwrap());
    assert_eq!(measure(&disk).unwrap(), BAD.digest);
    let wider_dispatches = Cell::new(0);
    continue_rollout(&disk, &boot, || {
        wider_dispatches.set(wider_dispatches.get() + 1)
    });
    assert_eq!(wider_dispatches.get(), 0);
    assert_eq!(measure(&follower).unwrap(), DRIFTED.digest);
    assert_eq!(writes.get(), 2);

    let recovery = Facts {
        intended: &RETAINED,
        prior: &BAD,
        ..prepared
    };
    let undo = allow_a1(&f, &mut store, &schema, &recovery, UNDO);
    let rollback = || {
        ImageEstate::rollback(
            writer(&forensic),
            hash(&approved),
            BAD.digest,
            RETAINED.digest,
        )
    };
    let rollback_service = dispatch(&recovery, Profile::Respond);
    let too_late = LocalIssuer::new(key.clone(), rollback(), move || window);
    assert_eq!(
        rollback_service.execute(
            &mut store,
            &too_late,
            request(hash(&undo), Some(hash(&approved))),
            &mut ReapplySnapshot::default()
        ),
        Err(ActuationError::Unauthorized)
    );
    assert_eq!(writes.get(), 2);
    let issuer = LocalIssuer::new(key.clone(), rollback(), clock);
    let rolled_back = rollback_service
        .execute(
            &mut store,
            &issuer,
            request(hash(&undo), Some(hash(&approved))),
            &mut ReapplySnapshot::default(),
        )
        .unwrap();
    assert_eq!(rolled_back.value()["event"], "undone");
    assert_eq!(rolled_back.value()["verified"], true);
    assert_eq!(measure(&disk).unwrap(), RETAINED.digest);
    assert!(healthy(&disk).unwrap());
    assert_eq!(
        check_property(&store, &recovery, CheckResult::Passed),
        original_property
    );
    assert_eq!(
        state(&fs::read(&disk).unwrap()).unwrap()["volatile"],
        json!([])
    );
    assert_eq!(writes.get(), 3);
    assert_eq!(measure(&follower).unwrap(), DRIFTED.digest);

    let repaired = Facts {
        intended: &REPAIRED,
        prior: &RETAINED,
        ..recovery
    };
    let repair = allow_a1(&f, &mut store, &schema, &repaired, REBUILD);
    let issuer = LocalIssuer::new(
        key.clone(),
        ImageEstate::rebuild(writer(&stage), RETAINED.digest, REPAIRED.digest),
        clock,
    );
    let result = dispatch(&repaired, Profile::Respond)
        .execute(
            &mut store,
            &issuer,
            request(hash(&repair), None),
            &mut Rebuild::default(),
        )
        .unwrap();
    assert_eq!(result.value()["verified"], true);
    assert_eq!(measure(&disk).unwrap(), REPAIRED.digest);
    assert_eq!(
        check_property(&store, &repaired, CheckResult::Passed),
        original_property
    );
    assert_eq!(writes.get(), 4);
    drop(store);
    f.verify(&first, f.records().last().unwrap());
}

fn continue_rollout(canary: &Path, execution: &Document, dispatch_next: impl FnOnce()) {
    if execution.value()["verified"] == true && healthy(canary).unwrap() {
        dispatch_next();
    }
}
