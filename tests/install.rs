use std::{
    ffi::OsStr,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::SystemTime,
};

use chrono::{DateTime, SecondsFormat, Utc};
use homefield::authority::canonical::{document_hash, sha256};
use serde_json::{Value, json};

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
        let directory = tempfile::tempdir().unwrap();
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
        let owner = key(directory.path().join("owner"));
        let other = key(directory.path().join("second"));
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
    assert_eq!(fixture.verify(&first, &record).lines().count(), 2);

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
    assert!(active["document"]["policy_digest"].is_string());
    assert!(active["document"]["compiled_digest"].is_string());
    assert!(
        fixture
            .verify(&first, &active)
            .contains("Verified 12 local records.")
    );

    let inspection = value(fixture.use_install("inspect", &[]));
    assert_eq!(inspection["profile"], "Map");
    assert_eq!(inspection["default_mode"], "shadow");
    assert_eq!(inspection["actuators"], json!([]));
    assert_eq!(inspection["supported_additions"], json!([]));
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

    let mut defaults = documents(&fixture.draft("defaults"));
    defaults["signatures_needed"] = json!(2);
    let defaults = fixture.draft_file("higher-defaults.json", defaults);
    let defaults = fixture.sign(&fixture.owner, "person:owner", &defaults);
    assert_eq!(
        value(fixture.use_install("activate", &[defaults.as_os_str()]))["event"],
        "activated"
    );

    let mut draft = documents(&fixture.draft("action_type-inspect_service"));
    draft["lock"] = json!("A1");
    let action = fixture.draft_file("locked-action.json", draft);
    let action = fixture.sign(&fixture.owner, "person:owner", &action);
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
            .contains("Verified 4 local records.")
    );
}
