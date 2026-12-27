use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::SystemTime,
};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use homefield::{
    authority::{
        canonical::{document_hash, sha256},
        signatures::LedgerKey,
        store::AuthorityStore,
    },
    estate::store::EstateStore,
    formats::{Document, parse_document},
    gate::decide::{RequestInput, RuntimeSnapshot},
    ledger::{GateRequest, export_a9},
    properties::first_estate::fact_schema,
    shadow::{Cost, Evaluation, Harness},
};
use serde_json::{Value, json};

#[path = "harden/credential_broker.rs"]
mod credential_broker;
#[path = "harden/preparation.rs"]
mod harden_preparation;
#[path = "range/harden/mod.rs"]
mod harden_range;
#[path = "range/hold/address/mod.rs"]
mod hold_address_range;
#[path = "range/hold/mod.rs"]
mod hold_range;
#[cfg(feature = "l11")]
#[path = "range/decoy/mod.rs"]
mod l11_range;
#[path = "authority/limits.rs"]
mod live_limits;
#[path = "range/map.rs"]
mod range_map;
#[path = "range/respond/mod.rs"]
mod respond_range;
#[path = "range/restore/mod.rs"]
mod restore_range;

/// The pinned controller verifies fresh stop, revocation, reset and monitor
/// receipts before launching /case. Check the payload boundary again here
/// so an ignored test invoked directly on the host fails before any setup.
fn in_qualification_payload() -> bool {
    use std::{env, os::unix::fs::MetadataExt};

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

struct Fixture {
    directory: tempfile::TempDir,
    root: PathBuf,
    export: PathBuf,
    request: PathBuf,
    owner: PathBuf,
    other: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::in_directory(tempfile::tempdir().unwrap())
    }

    fn in_directory(directory: tempfile::TempDir) -> Self {
        let owner = key(directory.path().join("owner"));
        let other = key(directory.path().join("second"));
        Self::from_keys(directory, owner, other)
    }

    fn with_owner(owner: &Path) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let other = directory.path().join("unused-second");
        Self::from_keys(directory, owner.to_path_buf(), other)
    }

    fn from_keys(directory: tempfile::TempDir, owner: PathBuf, other: PathBuf) -> Self {
        let at =
            DateTime::<Utc>::from(SystemTime::now()).to_rfc3339_opts(SecondsFormat::Secs, true);
        let export = directory.path().join("inventory.yaml");
        let observed = include_str!("../examples/properties/passing.yaml")
            .replace("2026-12-12T14:31:07Z", &at)
            .replace(
                r#""name":"management_internet_reachable","value":false"#,
                r#""name":"management_internet_reachable","value":true"#,
            );
        fs::write(&export, observed).unwrap();
        let mut permissions = fs::metadata(&export).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&export, permissions).unwrap();
        let request = directory.path().join("request.json");
        fs::write(
            &request,
            json!({
                "kind": "action_request", "spec": "adf/0.1", "action_type": "inspect_service",
                "target": "service:website", "arguments": {}, "findings": [],
                "requested_by": "person:owner", "requested": at,
            })
            .to_string(),
        )
        .unwrap();
        let root = directory.path().join("homefield");
        Self {
            directory,
            root,
            export,
            request,
            owner,
            other,
        }
    }

    fn install(&self, key: &Path) -> Output {
        self.run(
            "install",
            &[
                self.root.as_os_str(),
                key.with_extension("pub").as_os_str(),
                self.export.as_os_str(),
            ],
        )
    }

    fn draft(&self, name: &str) -> PathBuf {
        self.root.join("drafts").join(format!("{name}.json"))
    }

    fn draft_file(&self, name: &str, value: Value) -> PathBuf {
        let draft = self.directory.path().join(name);
        fs::write(&draft, value.to_string()).unwrap();
        draft
    }

    fn run(&self, command: &str, args: &[&OsStr]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_homefield"))
            .current_dir(self.directory.path())
            .arg(command)
            .args(args)
            .output()
            .unwrap()
    }

    fn use_install(&self, command: &str, args: &[&OsStr]) -> Output {
        let mut full = vec![self.root.as_os_str()];
        full.extend_from_slice(args);
        self.run(command, &full)
    }

    fn sign(&self, key: &Path, signer: &str, draft: &Path) -> PathBuf {
        let content = success(self.run("canonicalize", &[draft.as_os_str()]));
        let mut signer_process = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", "adf", "-f"])
            .arg(key)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        signer_process
            .stdin
            .take()
            .unwrap()
            .write_all(&content)
            .unwrap();
        let armored = success(signer_process.wait_with_output().unwrap());
        let signature = tempfile::NamedTempFile::new_in(self.directory.path()).unwrap();
        fs::write(signature.path(), armored).unwrap();
        let signed = self.run(
            "attach-signature",
            &[
                draft.as_os_str(),
                OsStr::new(signer),
                signature.path().as_os_str(),
            ],
        );
        let output = self.directory.path().join(format!(
            "signed-{}",
            draft.file_name().unwrap().to_str().unwrap()
        ));
        fs::write(&output, success(signed)).unwrap();
        output
    }

    fn sign_draft(&self, name: &str) -> PathBuf {
        self.sign(&self.owner, "person:owner", &self.draft(name))
    }

    fn verify(&self, first: &Path, record: &Value) -> String {
        let hash = document_hash(record).unwrap();
        let output = success(self.run(
            "ledger-verify",
            &[
                self.root.join("evidence").as_os_str(),
                self.root.join("ledger.pub").as_os_str(),
                first.as_os_str(),
                OsStr::new("person:owner"),
                OsStr::new("--head"),
                OsStr::new(&hash),
            ],
        ));
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("Head matches the independent checkpoint."));
        output
    }

    fn records(&self) -> Vec<Value> {
        let key =
            LedgerKey::from_openssh(&fs::read_to_string(self.root.join("ledger.pub")).unwrap())
                .unwrap();
        let mut output = Vec::new();
        export_a9(&self.root.join("evidence"), &key, &mut output).unwrap();
        String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

fn key(path: PathBuf) -> PathBuf {
    success(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&path)
            .output()
            .unwrap(),
    );
    path
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn rejected(output: Output, because: &str) {
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(because),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn value(output: Output) -> Value {
    serde_json::from_slice(&success(output)).unwrap()
}

fn documents(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[cfg(feature = "l9")]
#[test]
fn shadow_disposition_counts_a_cited_installation_finding() {
    let fixture = Fixture::new();
    success(fixture.install(&fixture.owner));
    let signers = fixture.sign_draft("signers");
    success(fixture.use_install("bootstrap", &[signers.as_os_str()]));
    let mut action = parse_document(
        include_str!("../examples/catalogs/dispositions.yaml")
            .split("\n---\n")
            .next()
            .unwrap(),
    )
    .unwrap()
    .value()
    .clone();
    action["target"] = json!("service");
    action["closes"] = json!(["service.review"]);
    fs::write(fixture.draft("close_finding"), action.to_string()).unwrap();
    let producer = "agent:test-reader";
    let class = json!({
        "kind": "finding_class", "spec": "adf/0.1", "id": "service.review",
        "subject": ["service"], "producers": [{"id": producer, "deterministic": false}],
        "replaces": null, "signatures": [],
    });
    fs::write(fixture.draft("service.review"), class.to_string()).unwrap();

    let mut request = documents(&fixture.request);
    request["action_type"] = json!("close_finding");
    request["findings"] = json!(["f-review"]);
    fs::write(&fixture.request, request.to_string()).unwrap();
    let decide = || value(fixture.use_install("decide", &[fixture.request.as_os_str()]));
    let missing = decide();
    assert_eq!(missing["document"]["outcome"], "refuse", "{missing}");
    assert_eq!(missing["document"]["refusal"], "precondition", "{missing}");

    let inbox = fixture.root.join("findings");
    fs::create_dir(&inbox).unwrap();
    let finding = json!({
        "kind": "finding", "spec": "adf/0.1", "id": "f-review",
        "class": "service.review", "subject": "service:website", "assets": [],
        "property": null, "produced_by": producer, "sources": ["source:inventory"],
        "observed": request["requested"], "evidence_ref": sha256(b"fixture evidence"),
    });
    let hash = sha256(b"f-review");
    fs::write(
        inbox.join(format!("{}.json", &hash[7..])),
        json!({"finding": finding, "producer": producer}).to_string(),
    )
    .unwrap();
    let cited = decide();
    assert_eq!(cited["document"]["shadow"], true);
    assert_eq!(cited["document"]["outcome"], "require_approval", "{cited}");
}

#[test]
fn one_owner_bootstraps_checks_decides_and_preserves_a_stop_on_reinstall() {
    let fixture = Fixture::new();
    let original_export = fs::read(&fixture.export).unwrap();
    assert_eq!(value(fixture.install(&fixture.owner))["installed"], true);

    let grant = fixture.draft_file("grant.json", json!({
        "kind": "grant", "spec": "adf/0.1", "id": "small-service", "state": "proposed",
        "signers": ["person:owner"], "signatures": [], "expires": "2099-01-01T00:00:00Z",
        "scope": "resource.id == \"service:website\"", "action_types": ["inspect_service"], "level": "A3",
    }));
    let signed_grant = fixture.sign(&fixture.owner, "person:owner", &grant);
    rejected(
        fixture.use_install("grant", &[signed_grant.as_os_str()]),
        "signer list",
    );

    let draft = fixture.draft("signers");
    rejected(
        fixture.use_install("bootstrap", &[draft.as_os_str()]),
        "missing signature",
    );
    let wrong = fixture.sign(&fixture.other, "person:owner", &draft);
    rejected(
        fixture.use_install("bootstrap", &[wrong.as_os_str()]),
        "signature",
    );
    let mut spoof = documents(&draft);
    spoof["people"][0]["key"] = json!(
        fs::read_to_string(fixture.other.with_extension("pub"))
            .unwrap()
            .trim()
    );
    let spoof = fixture.draft_file("spoof.json", spoof);
    let spoof = fixture.sign(&fixture.other, "person:owner", &spoof);
    rejected(
        fixture.use_install("bootstrap", &[spoof.as_os_str()]),
        "differs from",
    );

    let first = fixture.sign_draft("signers");
    let record = value(fixture.use_install("bootstrap", &[first.as_os_str()]));
    assert_eq!(record["sequence"], 1);
    let records = fixture.records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0], record);
    assert_eq!(records[1]["event"], "decided");
    assert_eq!(records[1]["document"]["shadow"], true);
    assert_eq!(records[1]["document"]["outcome"], "allow");
    assert_eq!(fixture.verify(&first, &records[1]).lines().count(), 2);
    success(fixture.use_install("bootstrap", &[first.as_os_str()]));
    assert_eq!(fixture.records(), records);

    let map = value(fixture.use_install("map", &[]));
    assert!(
        map["assets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|asset| asset["record"]["id"] == "service:website" && asset["fresh"] == true)
    );
    let report = value(fixture.use_install("check", &[]));
    let properties = report["properties"].as_array().unwrap();
    assert_eq!(report["shadow"], true);
    assert_eq!(properties.len(), 10);
    assert!(properties.iter().any(|item| {
        item["report"]["property"] == "no-public-management" && item["status"] == "violated"
    }));
    let shadow = value(fixture.use_install("decide", &[fixture.request.as_os_str()]));
    assert_eq!(shadow["document"]["shadow"], true);
    assert_eq!(shadow["document"]["outcome"], "allow");
    let mut policy_members: Vec<_> = fs::read_dir(fixture.root.join("drafts"))
        .unwrap()
        .map(|entry| document_hash(&documents(&entry.unwrap().path())).unwrap())
        .collect();
    policy_members.sort();
    assert_eq!(
        shadow["document"]["policy_digest"],
        sha256(&serde_json::to_vec(&policy_members).unwrap())
    );
    assert!(shadow["document"]["compiled_digest"].is_string());

    let stopped = value(fixture.use_install("pause", &[OsStr::new("hold-local")]));
    let public_key = fs::read(fixture.root.join("ledger.pub")).unwrap();
    assert_eq!(value(fixture.install(&fixture.owner))["installed"], false);
    rejected(fixture.install(&fixture.other), "installed trust root");
    assert_eq!(
        fs::read(fixture.root.join("ledger.pub")).unwrap(),
        public_key
    );
    let shadow = value(fixture.use_install("decide", &[fixture.request.as_os_str()]));
    assert_eq!(shadow["document"]["outcome"], "advise");
    let active = value(fixture.use_install(
        "decide",
        &[fixture.request.as_os_str(), OsStr::new("--active")],
    ));
    assert_eq!(active["document"]["refusal"], "policy_unreadable");
    assert!(active["document"]["policy_digest"].is_null());
    rejected(
        fixture.use_install("grant", &[signed_grant.as_os_str()]),
        "defaults",
    );

    let lift = fixture.draft_file(
        "lift.json",
        json!({
            "kind": "lift", "spec": "adf/0.1", "lifts": stopped["restriction_hash"],
            "signed": stopped["record"]["document"]["set"], "signatures": [],
        }),
    );
    rejected(
        fixture.use_install("lift", &[lift.as_os_str()]),
        "signature",
    );
    let lift = fixture.sign(&fixture.owner, "person:owner", &lift);
    assert_eq!(
        value(fixture.use_install("lift", &[lift.as_os_str()]))["event"],
        "lifted"
    );

    for name in [
        "defaults",
        "action_type-inspect_service",
        "finding_class-property.first-estate",
        "property-no-public-management",
    ] {
        let pending = fixture.draft(name);
        rejected(
            fixture.use_install("activate", &[pending.as_os_str()]),
            "signature",
        );
        let signed = fixture.sign_draft(name);
        assert_eq!(
            value(fixture.use_install("activate", &[signed.as_os_str()]))["event"],
            "activated"
        );
    }
    let active_check = value(fixture.use_install("check", &[OsStr::new("--active")]));
    assert_eq!(active_check["shadow"], false);
    let properties = active_check["properties"].as_array().unwrap();
    assert_eq!(properties.len(), 1);
    assert_eq!(properties[0]["status"], "violated");
    rejected(
        fixture.use_install("grant", &[grant.as_os_str()]),
        "no valid signature",
    );
    let changed_grant = fixture.draft_file("changed-grant.json", {
        let mut changed = documents(&signed_grant);
        changed["level"] = json!("A2");
        changed
    });
    rejected(
        fixture.use_install("grant", &[changed_grant.as_os_str()]),
        "no valid signature",
    );
    assert_eq!(
        value(fixture.use_install("grant", &[signed_grant.as_os_str()]))["event"],
        "activated"
    );

    let active = value(fixture.use_install(
        "decide",
        &[fixture.request.as_os_str(), OsStr::new("--active")],
    ));
    assert_eq!(active["document"]["shadow"], false);
    assert_eq!(active["document"]["outcome"], "allow");
    assert_eq!(active["document"]["errors"], json!([]));
    assert!(
        active["document"]["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .all(|reason| !reason.as_str().unwrap().contains("hourly count"))
    );
    assert_eq!(
        value(fixture.use_install("approval-notices", &[OsStr::new("person:owner")])),
        json!([]),
    );
    assert!(active["document"]["policy_digest"].is_string());
    assert!(active["document"]["compiled_digest"].is_string());
    assert!(
        fixture
            .verify(&first, &active)
            .contains("Verified 13 local records.")
    );

    let inspection = value(fixture.use_install("inspect", &[]));
    assert_eq!(inspection["profile"], "Map");
    assert_eq!(inspection["default_mode"], "shadow");
    assert_eq!(inspection["actuators"], json!([]));
    let additions = match std::env::var("HOMEFIELD_MATRIX_FEATURES") {
        Ok(selection) => selection
            .split(',')
            .filter(|feature| !feature.is_empty())
            .map(str::to_ascii_uppercase)
            .collect::<Vec<_>>(),
        Err(std::env::VarError::NotPresent) => [
            cfg!(feature = "l1"),
            cfg!(feature = "l2"),
            cfg!(feature = "l3"),
            cfg!(feature = "l4"),
            cfg!(feature = "l5"),
            cfg!(feature = "l6"),
            cfg!(feature = "l7"),
            cfg!(feature = "l8"),
            cfg!(feature = "l9"),
            cfg!(feature = "l10"),
            cfg!(feature = "l11"),
            cfg!(feature = "l12"),
        ]
        .into_iter()
        .enumerate()
        .filter(|(_, enabled)| *enabled)
        .map(|(index, _)| format!("L{}", index + 1))
        .collect(),
        Err(error) => panic!("invalid matrix feature selection: {error}"),
    };
    println!("supported-additions {}", inspection["supported_additions"]);
    let expected = json!(additions);
    let matches_selection = |result: &Value| result["supported_additions"] == expected;
    assert!(
        matches_selection(&inspection),
        "inspect reported {}, expected {expected}",
        inspection["supported_additions"]
    );
    let mut incomplete = inspection.clone();
    if incomplete["supported_additions"]
        .as_array_mut()
        .unwrap()
        .pop()
        .is_some()
    {
        assert!(!matches_selection(&incomplete));
    }
    assert_eq!(fs::read(&fixture.export).unwrap(), original_export);
    let ledger_key = fs::read(fixture.root.join("ledger")).unwrap();
    let owner_key = fs::read(fixture.owner).unwrap();
    assert_ne!(owner_key, ledger_key);
    assert!(!contains_private_key(&fixture.root, &owner_key));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&fixture.root).unwrap().permissions().mode() & 0o077,
            0
        );
        assert_eq!(
            fs::metadata(fixture.root.join("ledger"))
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
        assert_eq!(
            fs::metadata(&fixture.export).unwrap().permissions().mode() & 0o222,
            0
        );
    }
}

fn contains_private_key(directory: &Path, key: &[u8]) -> bool {
    fs::read_dir(directory).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        if path.is_dir() {
            contains_private_key(&path, key)
        } else {
            fs::read(&path)
                .unwrap()
                .windows(key.len())
                .any(|bytes| bytes == key)
        }
    })
}

#[test]
fn first_defaults_apply_the_new_threshold_to_subsequent_changes() {
    let fixture = Fixture::new();
    success(fixture.install(&fixture.owner));
    let defaults_path = fixture.draft("defaults");
    let mut defaults = documents(&defaults_path);
    defaults["signatures_needed"] = json!(2);
    fs::write(&defaults_path, defaults.to_string()).unwrap();
    let action_path = fixture.draft("action_type-inspect_service");
    let mut action = documents(&action_path);
    action["lock"] = json!("A1");
    fs::write(&action_path, action.to_string()).unwrap();
    let first = fixture.sign_draft("signers");
    success(fixture.use_install("bootstrap", &[first.as_os_str()]));

    let mut signers = documents(&first);
    signers["replaces"] = json!(document_hash(&signers).unwrap());
    signers["signatures"] = json!([]);
    signers["people"].as_array_mut().unwrap().push(json!({
        "id": "person:second", "signs": ["rules"],
        "key": fs::read_to_string(fixture.other.with_extension("pub")).unwrap().trim(),
    }));
    let signers = fixture.draft_file("second-signer.json", signers);
    let signers = fixture.sign(&fixture.owner, "person:owner", &signers);
    success(fixture.use_install("activate", &[signers.as_os_str()]));

    let defaults = fixture.sign_draft("defaults");
    assert_eq!(
        value(fixture.use_install("activate", &[defaults.as_os_str()]))["event"],
        "activated"
    );

    let action = fixture.sign_draft("action_type-inspect_service");
    rejected(fixture.use_install("activate", &[action.as_os_str()]), "2");
    let action = fixture.sign(&fixture.other, "person:second", &action);
    rejected(
        fixture.use_install("activate", &[action.as_os_str()]),
        "no matching request",
    );
    let list = fixture.draft_file("witnesses.json", json!([documents(&fixture.request)]));
    let receipt = value(fixture.use_install(
        "activate",
        &[
            action.as_os_str(),
            OsStr::new("--witnesses"),
            list.as_os_str(),
        ],
    ));
    assert_eq!(
        receipt["document"]["signatures"].as_array().unwrap().len(),
        2
    );
    assert!(
        fixture
            .verify(&first, &receipt)
            .contains("Verified 5 local records.")
    );
}

fn harness(version: u8) -> Value {
    json!({
        "agent": "agent:planner",
        "model": "fixture-model",
        "harness": "fixture-harness 1",
        "settings_digest": sha256(&[version]),
    })
}

fn stage(fixture: &Fixture, name: &str, candidate: Value, version: u8, outcome: &str) -> PathBuf {
    let trial = json!({
        "request": documents(&fixture.request),
        "owner_outcome": outcome,
        "cost": {"tokens": 123, "seconds": 4},
    });
    let plan = fixture.draft_file(
        &format!("plan-{name}.json"),
        json!({
            "target": "service:website",
            "harness": harness(version),
            "candidate": candidate,
            "trials": [trial.clone(), trial],
        }),
    );
    let report = value(fixture.use_install("shadow-stage", &[plan.as_os_str()]));
    fixture.draft_file(&format!("report-{name}.json"), report)
}

#[test]
fn rollout_requires_current_scoped_comparisons_and_external_policy_signatures() {
    let fixture = Fixture::new();
    success(fixture.install(&fixture.owner));
    let first = fixture.sign_draft("signers");
    success(fixture.use_install("bootstrap", &[first.as_os_str()]));
    for draft in [
        "defaults",
        "action_type-inspect_service",
        "finding_class-property.first-estate",
    ] {
        success(fixture.use_install("activate", &[fixture.sign_draft(draft).as_os_str()]));
    }
    let before = value(fixture.use_install("map", &[]));
    let initial_policy = value(fixture.use_install("inspect", &[]))["policy_digest"].clone();
    let mut new_action = documents(&fixture.draft("action_type-inspect_service"));
    new_action["id"] = json!("inspect_new_service");
    fs::write(
        fixture.draft("action_type-inspect_new_service"),
        new_action.to_string(),
    )
    .unwrap();
    let new_action = fixture.sign_draft("action_type-inspect_new_service");
    rejected(
        fixture.use_install("activate", &[new_action.as_os_str()]),
        "requires a passing",
    );
    let property_path = fixture.draft("property-no-public-management");
    let mut edited_property = documents(&property_path);
    edited_property["statement"] = json!("A new statement after the bootstrap observation.");
    fs::write(&property_path, edited_property.to_string()).unwrap();
    let edited_property = fixture.sign_draft("property-no-public-management");
    rejected(
        fixture.use_install("activate", &[edited_property.as_os_str()]),
        "requires a passing",
    );
    let property_plan = |name: &str, candidate: Value, expected: &str| {
        let plan = fixture.draft_file(
            &format!("{name}-plan.json"),
            json!({
                "target": "service:website", "harness": harness(1),
                "candidate": {"policy": candidate}, "owner_property": expected,
                "trials": [{"request": documents(&fixture.request), "owner_outcome": "allow",
                    "cost": {"tokens": 0, "seconds": 0}}],
            }),
        );
        let report = value(fixture.use_install("shadow-stage", &[plan.as_os_str()]));
        fixture.draft_file(&format!("{name}-report.json"), report)
    };
    let excluded = property_plan("excluded", documents(&edited_property), "passed");
    let compare_property =
        |path: &Path| value(fixture.use_install("shadow-compare", &[path.as_os_str()]));
    assert_eq!(compare_property(&excluded)["passed"], false);
    let mut included = documents(&edited_property);
    included["scope"] = json!("resource.type == \"service\"");
    included["check"] = json!("resource.criticality == 1");
    let disagreement = property_plan("disagreement", included.clone(), "passed");
    assert_eq!(compare_property(&disagreement)["passed"], false);
    let success_report = property_plan("violation", included.clone(), "violated");
    let comparison = compare_property(&success_report);
    assert_eq!(comparison["passed"], true);
    assert_eq!(comparison["property"]["report"]["selected_count"], 1);
    assert_eq!(
        comparison["property"]["report"]["findings"][0]["subject"],
        "service:website"
    );
    let mut altered = documents(&success_report);
    altered["run"]["property"]["owner_outcome"] = json!("passed");
    let altered = fixture.draft_file("altered-property-report.json", altered);
    rejected(
        fixture.use_install("shadow-compare", &[altered.as_os_str()]),
        "signed evidence",
    );
    let mut draft = documents(&fixture.draft("action_type-inspect_service"));
    draft["replaces"] = json!(document_hash(&draft).unwrap());
    draft["effect"] = json!("Read the current service record.");
    let proposal = fixture.draft_file("proposal.json", draft.clone());
    let signed = fixture.sign(&fixture.owner, "person:owner", &proposal);
    let candidate = json!({"policy": draft});

    rejected(
        fixture.use_install("activate", &[signed.as_os_str()]),
        "requires a passing",
    );
    let mut scoped = candidate.clone();
    scoped["policy"]["arguments"]["peer"] = json!("asset");
    let mut request = documents(&fixture.request);
    request["arguments"]["peer"] = json!("service:management");
    let outside = fixture.draft_file(
        "outside-scope.json",
        json!({
            "target": "service:website",
            "harness": harness(1),
            "candidate": scoped,
            "trials": [{
                "request": request, "owner_outcome": "allow",
                "cost": {"tokens": 123, "seconds": 4},
            }],
        }),
    );
    rejected(
        fixture.use_install("shadow-stage", &[outside.as_os_str()]),
        "outside its scope",
    );
    let failed = stage(&fixture, "failed", candidate.clone(), 1, "advise");
    let failed_result = value(fixture.use_install("shadow-compare", &[failed.as_os_str()]));
    assert_eq!(failed_result["passed"], false);
    rejected(
        fixture.use_install(
            "activate",
            &[
                signed.as_os_str(),
                OsStr::new("--stage"),
                failed.as_os_str(),
            ],
        ),
        "did not pass",
    );
    let first_run = stage(&fixture, "one", candidate.clone(), 1, "allow");
    let second_run = stage(&fixture, "two", candidate, 2, "allow");
    let compare = |path: &Path| value(fixture.use_install("shadow-compare", &[path.as_os_str()]));
    let one = compare(&first_run);
    let two = compare(&second_run);
    assert_eq!(one["passed"], true);
    assert_eq!(two["passed"], true);
    assert_ne!(one["run"], two["run"]);
    assert_ne!(one["harness"], two["harness"]);
    assert_eq!(one["target"], two["target"]);
    for index in 0..2 {
        assert_eq!(
            one["comparisons"][index]["request_hash"],
            two["comparisons"][index]["request_hash"]
        );
        assert_ne!(
            one["comparisons"][index]["decision"],
            two["comparisons"][index]["decision"]
        );
        assert_eq!(
            one["comparisons"][index]["cost"],
            json!({"tokens": 123, "seconds": 4})
        );
    }
    assert_eq!(value(fixture.use_install("map", &[])), before);
    assert_eq!(
        value(fixture.use_install("inspect", &[]))["policy_digest"],
        initial_policy
    );
    let mut forged = documents(&second_run);
    forged["decisions"][0] = documents(&first_run)["decisions"][0].clone();
    let forged = fixture.draft_file("forged.json", forged);
    rejected(
        fixture.use_install("shadow-compare", &[forged.as_os_str()]),
        "signed evidence",
    );
    rejected(
        fixture.use_install(
            "activate",
            &[
                proposal.as_os_str(),
                OsStr::new("--stage"),
                second_run.as_os_str(),
            ],
        ),
        "signature",
    );

    let detection = fixture.draft_file("detection.json", json!({"event": "sample"}));
    let artifact = json!({"artifact": sha256(&fs::read(&detection).unwrap())});
    let detection_report = stage(&fixture, "detection", artifact, 1, "allow");
    let config = fixture.draft_file("harness.json", harness(1));
    let other_config = fixture.draft_file("other-harness.json", harness(2));
    let verify = |path: &Path, harness: &Path| {
        fixture.use_install(
            "shadow-verify",
            &[
                path.as_os_str(),
                harness.as_os_str(),
                detection_report.as_os_str(),
            ],
        )
    };
    assert_eq!(value(verify(&detection, &config))["passed"], true);
    rejected(
        verify(&detection, &other_config),
        "different candidate or harness",
    );
    rejected(verify(&proposal, &config), "different candidate or harness");
    success(fixture.use_install(
        "activate",
        &[
            signed.as_os_str(),
            OsStr::new("--stage"),
            second_run.as_os_str(),
        ],
    ));
    rejected(verify(&detection, &config), "policy in force changed");
    let mut request = documents(&fixture.request);
    request["action_type"] = json!("inspect_new_service");
    let plan = fixture.draft_file(
        "new-content-stage.json",
        json!({
            "target": "service:website",
            "harness": harness(1),
            "candidate": {"policy": documents(&new_action)},
            "trials": [{
                "request": request, "owner_outcome": "allow",
                "cost": {"tokens": 123, "seconds": 4},
            }],
        }),
    );
    let report = value(fixture.use_install("shadow-stage", &[plan.as_os_str()]));
    let report = fixture.draft_file("new-content-report.json", report);
    success(fixture.use_install(
        "activate",
        &[
            new_action.as_os_str(),
            OsStr::new("--stage"),
            report.as_os_str(),
        ],
    ));
    let report = property_plan("current-property", included.clone(), "violated");
    let property = fixture.draft_file("staged-property.json", included);
    let property = fixture.sign(&fixture.owner, "person:owner", &property);
    success(fixture.use_install(
        "activate",
        &[
            property.as_os_str(),
            OsStr::new("--stage"),
            report.as_os_str(),
        ],
    ));
    assert!(
        fixture
            .records()
            .iter()
            .all(|record| record["event"] != "carried_out")
    );
}

fn parsed(value: &Value) -> Document {
    parse_document(&value.to_string()).unwrap()
}

fn install_limited_action(fixture: &Fixture) -> Value {
    success(fixture.install(&fixture.owner));
    let defaults_path = fixture.draft("defaults");
    let mut defaults = documents(&defaults_path);
    defaults["matrix"]["moderate"]["single"] = json!("A2");
    fs::write(&defaults_path, defaults.to_string()).unwrap();
    let action_path = fixture.draft("action_type-inspect_service");
    let mut action = documents(&action_path);
    action["changes_state"] = json!(true);
    action["lease"] = json!("10m");
    action["rate_limit"] = json!(4);
    action["reversibility"]["tested_on"] = json!(["service"]);
    fs::write(&action_path, action.to_string()).unwrap();
    success(fixture.use_install("bootstrap", &[fixture.sign_draft("signers").as_os_str()]));
    success(fixture.use_install("activate", &[fixture.sign_draft("defaults").as_os_str()]));
    let signed = fixture.sign_draft("action_type-inspect_service");
    let request = documents(&fixture.request);
    let witnesses = fixture.draft_file("witnesses.json", json!([request.clone()]));
    success(fixture.use_install(
        "activate",
        &[
            signed.as_os_str(),
            OsStr::new("--witnesses"),
            witnesses.as_os_str(),
        ],
    ));
    request
}

#[test]
fn shadow_rates_follow_each_run_and_leave_the_live_history_unchanged() {
    let fixture = Fixture::new();
    let request = install_limited_action(&fixture);
    let active = || {
        value(fixture.use_install(
            "decide",
            &[fixture.request.as_os_str(), OsStr::new("--active")],
        ))
    };
    let has_count = |record: &Value, count: u64| {
        assert!(
            record["document"]["reasons"]
                .as_array()
                .unwrap()
                .contains(&json!(format!(
                    "the hourly count for inspect_service was {count} before this decision"
                ))),
            "{record}"
        );
    };
    has_count(&active(), 0);
    let before = fs::read(&fixture.export).unwrap();
    let at = fixture.records().last().unwrap()["recorded"]
        .as_str()
        .unwrap()
        .parse::<DateTime<Utc>>()
        .unwrap();
    let key =
        LedgerKey::from_openssh(&fs::read_to_string(fixture.root.join("ledger.pub")).unwrap())
            .unwrap();
    let mut authority = AuthorityStore::open(
        &fixture.root,
        "person:owner",
        ["component:local-owner-cli".to_owned()],
        &key,
        ssh_key::PrivateKey::read_openssh_file(fixture.root.join("ledger")).unwrap(),
    )
    .unwrap();
    let restriction = authority
        .restrict(
            "rate-demo",
            json!({"rate_limit": {"action_type": "inspect_service", "limit": 2}}),
            "component:local-owner-cli",
            at,
        )
        .unwrap();
    let (_, snapshot) = EstateStore::open(fixture.root.join("estate"))
        .unwrap()
        .snapshot_at(at)
        .unwrap()
        .unwrap();
    let schema = fact_schema().unwrap();
    let class = parsed(&documents(
        &fixture.draft("finding_class-property.first-estate"),
    ));
    let property = documents(&fixture.draft("property-no-public-management"));
    let original = parsed(&property);
    let mut property = property;
    property["statement"] = json!("Revised wording for the unused proposal");
    let edited = parsed(&property);
    let original_policy = authority
        .compile_shadow(&schema, at, &[&class, &original])
        .unwrap();
    let edited_policy = authority
        .compile_shadow(&schema, at, &[&class, &edited])
        .unwrap();
    assert_ne!(
        original_policy.policy_digest(),
        edited_policy.policy_digest()
    );
    assert_eq!(
        original_policy.compiled_digest(),
        edited_policy.compiled_digest()
    );
    let initial_live = authority.compile(&schema, at).unwrap();
    let mut members = initial_live.member_hashes().to_vec();
    assert!(members.contains(&document_hash(&restriction.value()["document"]).unwrap()));
    assert!(!members.contains(&document_hash(original.value()).unwrap()));
    members.extend([
        document_hash(class.value()).unwrap(),
        document_hash(original.value()).unwrap(),
    ]);
    members.sort_unstable();
    assert_eq!(original_policy.member_hashes(), members);
    assert_eq!(
        original_policy.policy_digest(),
        sha256(&serde_json::to_vec(&members).unwrap())
    );

    let rechecks = BTreeMap::new();
    let mut runs = [Evaluation::default(), Evaluation::default()];
    for (index, evaluation) in runs.iter_mut().enumerate() {
        let harness: Harness = serde_json::from_value(harness(index as u8 + 1)).unwrap();
        let attribution = harness.attribution(Cost {
            tokens: 123,
            seconds: 4,
        });
        for (elapsed, count, outcome) in [
            (0, 0, "allow"),
            (0, 1, "allow"),
            (0, 2, "require_approval"),
            (300, 2, "require_approval"),
            (3599, 2, "require_approval"),
            (3600, 0, "allow"),
        ] {
            let now = at + Duration::seconds(elapsed);
            let policy = authority
                .compile_shadow(&schema, now, &[&class, &original])
                .unwrap();
            let record = evaluation
                .decide(
                    &mut authority,
                    GateRequest {
                        now,
                        policy: Ok(&policy),
                        request: RequestInput::Decoded(&request),
                        runtime: RuntimeSnapshot {
                            pause: Some(false),
                            hourly_count: None,
                            ledger_writable: true,
                            rechecks: &rechecks,
                        },
                        asking: None,
                    },
                    &attribution,
                    || Ok(Some(&snapshot)),
                    |_| None,
                    None,
                )
                .unwrap();
            has_count(record.value(), count);
            assert_eq!(record.value()["document"]["outcome"], outcome);
            assert_eq!(record.value()["document"]["shadow"], true);
        }
    }
    for level in ["A0", "A1", "A2", "A3"] {
        let mut defaults = documents(&fixture.draft("defaults"));
        for band in ["low", "moderate", "high"] {
            for strength in ["single", "corroborated", "mechanical"] {
                defaults["matrix"][band][strength] = json!(level);
            }
        }
        let proposed = parsed(&defaults);
        let policy = authority.compile_shadow(&schema, at, &[&proposed]).unwrap();
        let record = Evaluation::default()
            .decide(
                &mut authority,
                GateRequest {
                    now: at,
                    policy: Ok(&policy),
                    request: RequestInput::Decoded(&request),
                    runtime: RuntimeSnapshot {
                        pause: Some(false),
                        hourly_count: None,
                        ledger_writable: true,
                        rechecks: &rechecks,
                    },
                    asking: None,
                },
                &serde_json::from_value::<Harness>(harness(1))
                    .unwrap()
                    .attribution(Cost {
                        tokens: 0,
                        seconds: 0,
                    }),
                || Ok(Some(&snapshot)),
                |_| None,
                None,
            )
            .unwrap();
        assert_eq!(record.value()["document"]["autonomy"], level);
    }
    let final_live = authority.compile(&schema, at).unwrap();
    assert_eq!(initial_live.policy_digest(), final_live.policy_digest());
    assert_eq!(initial_live.compiled_digest(), final_live.compiled_digest());
    drop(authority);
    has_count(&active(), 1);
    assert_eq!(fs::read(&fixture.export).unwrap(), before);
    assert!(
        fixture
            .records()
            .iter()
            .all(|record| record["event"] != "carried_out")
    );
}

#[test]
fn owner_reviews_and_submits_an_externally_signed_answer_for_one_decision() {
    owner_review(Fixture::new());
}

fn owner_review(fixture: Fixture) {
    success(fixture.install(&fixture.owner));
    let action = fixture.draft("action_type-inspect_service");
    let mut draft = documents(&action);
    draft["lock"] = "A1".into();
    fs::write(&action, draft.to_string()).unwrap();

    let first = fixture.sign_draft("signers");
    success(fixture.use_install("bootstrap", &[first.as_os_str()]));
    let defaults = fixture.sign_draft("defaults");
    success(fixture.use_install("activate", &[defaults.as_os_str()]));
    let action = fixture.sign_draft("action_type-inspect_service");
    let witnesses = fixture.draft_file(
        "approval-witnesses.json",
        json!([documents(&fixture.request)]),
    );
    success(fixture.use_install(
        "activate",
        &[
            action.as_os_str(),
            OsStr::new("--witnesses"),
            witnesses.as_os_str(),
        ],
    ));

    let stage = || {
        value(fixture.use_install(
            "decide",
            &[fixture.request.as_os_str(), OsStr::new("--active")],
        ))
    };
    let asked = stage();
    let other = stage();
    let hash = OsStr::new(asked["decision"].as_str().unwrap());
    let review = value(fixture.use_install("review", &[hash]));
    assert_eq!(review["decision_hash"], asked["decision"]);
    assert_eq!(review["decision"], asked["document"]);
    assert!(review["undo"].is_null());
    assert_eq!(review["evidence"], json!([]));
    assert_eq!(
        review["decision"]["approval"]["approvers"],
        json!(["person:owner"])
    );

    let draft = fixture.draft_file("approval.json", json!({
        "kind": "approval", "spec": "adf/0.1", "decision": review["decision_hash"],
        "request_hash": review["decision"]["request_hash"],
        "approver": "person:owner", "answer": "approve", "decided": asked["document"]["decided"],
    }));
    let signed = fixture.sign(&fixture.owner, "person:owner", &draft);
    rejected(
        fixture.use_install(
            "answer",
            &[
                OsStr::new(other["decision"].as_str().unwrap()),
                signed.as_os_str(),
            ],
        ),
        "different asking decision",
    );
    let result = value(fixture.use_install("answer", &[hash, signed.as_os_str()]));
    assert_eq!(result["answer"]["event"], "approved");
    assert_eq!(result["answer"]["decision"], asked["decision"]);
    assert_eq!(result["replay"]["document"]["autonomy"], "A1");
    assert_eq!(result["replay"]["document"]["outcome"], "allow");
    assert_eq!(result["replay"]["document"]["requested_by"], "person:owner");
    assert_eq!(
        result["replay"]["document"]["approvals"],
        json!([document_hash(&documents(&signed)).unwrap()])
    );
    assert_eq!(fixture.records().last().unwrap(), &result["replay"]);
    rejected(
        fixture.use_install("resume-approval", &[hash]),
        "open asking decision",
    );
    rejected(
        fixture.use_install("answer", &[hash, signed.as_os_str()]),
        "open asking decision",
    );
    assert!(
        fixture
            .records()
            .iter()
            .all(|record| record["event"] != "carried_out")
    );
    assert!(
        fixture
            .verify(&first, &result["replay"])
            .contains("Verified")
    );

    let stopped = value(fixture.use_install("pause", &[OsStr::new("core-stop")]));
    assert_eq!(stage()["document"]["outcome"], "advise");
    let lift = fixture.draft_file(
        "lift.json",
        json!({
            "kind":"lift", "spec":"adf/0.1", "lifts": stopped["restriction_hash"],
            "signed": stopped["record"]["document"]["set"], "signatures": [],
        }),
    );
    let lift = fixture.sign(&fixture.owner, "person:owner", &lift);
    assert_eq!(
        value(fixture.use_install(
            "lift",
            &[
                lift.as_os_str(),
                OsStr::new("--witnesses"),
                witnesses.as_os_str(),
            ],
        ))["event"],
        "lifted"
    );
    let resumed = stage();
    assert_eq!(resumed["document"]["outcome"], "require_approval");
    assert_ne!(resumed["decision"], asked["decision"]);
    assert!(
        fixture
            .records()
            .iter()
            .all(|record| record["event"] != "carried_out")
    );
    fixture.verify(&first, &resumed);
}

#[test]
#[ignore = "requires a fresh disconnected core qualification guest"]
fn range_core_owner() {
    assert!(in_qualification_payload());
    let external = tempfile::tempdir().unwrap();
    let owner = key(external.path().join("owner"));
    let fixture = || Fixture::with_owner(&owner);
    range_map::map(fixture());
    owner_review(fixture());
    harden_range::approved_repair(fixture());
    hold_range::requested_release(fixture);
    respond_range::eviction(fixture);
    restore_range::rehearse(fixture(), true);
}

#[test]
fn owner_sweeps_deadlines_and_reads_one_durable_notice() {
    let fixture = Fixture::new();
    success(fixture.install(&fixture.owner));
    let defaults = fixture.draft("defaults");
    let mut draft = documents(&defaults);
    draft["approval"]["low"]["deadline"] = "0s".into();
    fs::write(defaults, draft.to_string()).unwrap();
    let path = fixture.draft("action_type-inspect_service");
    let mut primary = documents(&path);
    let mut fallback = primary.clone();
    fallback["id"] = "fallback_read".into();
    let fallback_path = fixture.draft("action_type-fallback_read");
    fs::write(&fallback_path, fallback.to_string()).unwrap();
    primary["lock"] = "A1".into();
    primary["fallback"] = "fallback_read".into();
    fs::write(path, primary.to_string()).unwrap();
    let first = fixture.sign_draft("signers");
    success(fixture.use_install("bootstrap", &[first.as_os_str()]));
    let defaults = fixture.sign_draft("defaults");
    success(fixture.use_install("activate", &[defaults.as_os_str()]));

    let fallback = fixture.sign(&fixture.owner, "person:owner", &fallback_path);
    let at = fixture.records().last().unwrap()["recorded"]
        .as_str()
        .unwrap()
        .parse::<DateTime<Utc>>()
        .unwrap();
    let ledger_key =
        LedgerKey::from_openssh(&fs::read_to_string(fixture.root.join("ledger.pub")).unwrap())
            .unwrap();
    let mut authority = AuthorityStore::open(
        &fixture.root,
        "person:owner",
        ["component:local-owner-cli".to_owned()],
        &ledger_key,
        ssh_key::PrivateKey::read_openssh_file(fixture.root.join("ledger")).unwrap(),
    )
    .unwrap();
    authority
        .activate_version(
            &fact_schema().unwrap(),
            &parsed(&documents(&fallback)),
            at,
            &[],
        )
        .unwrap();
    drop(authority);

    let primary = fixture.sign_draft("action_type-inspect_service");
    let witnesses = fixture.draft_file(
        "expiry-witnesses.json",
        json!([documents(&fixture.request)]),
    );
    success(fixture.use_install(
        "activate",
        &[
            primary.as_os_str(),
            OsStr::new("--witnesses"),
            witnesses.as_os_str(),
        ],
    ));

    let ask = value(fixture.use_install(
        "decide",
        &[fixture.request.as_os_str(), OsStr::new("--active")],
    ));
    assert_eq!(ask["document"]["outcome"], "require_approval");
    let result = value(fixture.use_install("expire-approvals", &[]));
    assert_eq!(result["processed"], json!([ask["decision"]]));
    let [fallback] = result["fallback_decisions"].as_array().unwrap().as_slice() else {
        panic!("expected one fallback decision");
    };
    assert_eq!(fallback["document"]["action_type"], "fallback_read");
    assert_eq!(fallback["document"]["target"], ask["document"]["target"]);
    let repeat = value(fixture.use_install("expire-approvals", &[]));
    assert_eq!(repeat, json!({"processed": [], "fallback_decisions": []}));
    let notices = value(fixture.use_install("approval-notices", &[OsStr::new("person:owner")]));
    assert_eq!(notices.as_array().unwrap().len(), 1);
    assert_eq!(notices[0]["id"], ask["decision"]);
    assert_eq!(notices[0]["fallback_decision"], fallback["decision"]);
    assert!(fixture.verify(&first, fallback).contains("Verified"));
}
