use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use homefield::{
    authority::{
        canonical::{canonical_document, document_hash},
        signatures::{LedgerKey, SignatureError, SignerList},
    },
    catalog::{ActionType, Catalog},
    estate::snapshot::ResolvedTarget,
    formats::{Document, Value, decode_signing_draft, parse_document},
    gate::{
        reach::Reach,
        regret::{BandThresholds, RegretPredicate, grade_regret},
        strength::{Strength, count_findings},
    },
};
use serde_json::json;
use tempfile::{NamedTempFile, TempDir};

const OWNER: &str = "person:owner";
const SECOND: &str = "person:second";
const APPROVER: &str = "person:approver";
const OUTSIDE: &str = "person:outside";
const HASH: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Key {
    path: PathBuf,
    public: String,
}

impl Key {
    fn generate(dir: &Path, name: &str, algorithm: &str) -> Self {
        let path = dir.join(name);
        checked(
            Command::new("ssh-keygen")
                .args(["-q", "-t", algorithm, "-N", "", "-f"])
                .arg(&path),
        );
        let public = fs::read_to_string(path.with_extension("pub")).unwrap();
        Self {
            path,
            public: public.trim_end().to_owned(),
        }
    }

    fn person(&self, id: &str, roles: &[&str]) -> Value {
        json!({"id": id, "key": self.public, "signs": roles})
    }

    fn entry(&self, id: &str, value: &Value) -> Value {
        json!({"signer": id, "signature": self.sign(canonical_document(value).unwrap().as_bytes(), "adf")})
    }

    fn sign(&self, message: &[u8], namespace: &str) -> String {
        let mut input = NamedTempFile::new_in(self.path.parent().unwrap()).unwrap();
        input.write_all(message).unwrap();
        checked(
            Command::new("ssh-keygen")
                .args(["-Y", "sign", "-f"])
                .arg(&self.path)
                .args(["-n", namespace])
                .arg(input.path()),
        );
        let mut signature = input.path().as_os_str().to_owned();
        signature.push(".sig");
        fs::read_to_string(signature).unwrap()
    }
}

fn disposable() -> TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&root).unwrap();
    tempfile::Builder::new()
        .prefix("adf-sshsig-")
        .tempdir_in(root)
        .unwrap()
}

fn checked(command: &mut Command) -> Output {
    let output = command
        .output()
        .expect("OpenSSH ssh-keygen and the Homefield CLI must be available");
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn document(value: &Value) -> Document {
    parse_document(&value.to_string()).unwrap()
}

fn signer_document(people: Vec<Value>) -> Value {
    json!({"kind":"signers","spec":"adf/0.1","people":people,"replaces":null,"signatures":[]})
}

fn grant(names: &[&str]) -> Value {
    json!({
        "kind":"grant","spec":"adf/0.1","id":"local-grant","state":"proposed",
        "signers":names,"signatures":[],"expires":"2026-12-15T00:00:00Z",
        "scope":"resource.type == \"host\"","action_types":["isolate_host"],"level":"A2"
    })
}

fn defaults(count: u64) -> Value {
    let source = fs::read_to_string(".adf-spec/spec/core.md").unwrap();
    let (_, defaults) = source
        .split_once("The shipped defaults, for one owner:")
        .unwrap();
    let (_, defaults) = defaults.split_once("```yaml\n").unwrap();
    let (defaults, _) = defaults.split_once("\n```").unwrap();
    let mut defaults: Value = serde_yaml_ng::from_str(defaults).unwrap();
    defaults["signatures_needed"] = json!(count);
    defaults["signatures"] = json!([]);
    defaults
}

fn ledger(key: &Key) -> LedgerKey {
    LedgerKey::from_openssh(&key.public).unwrap()
}

#[test]
fn regret_uses_the_thresholds_of_a_signed_defaults_replacement() {
    use RegretPredicate::{ModerateFallback, ShortAutomaticUndo, WideReach};

    let dir = disposable();
    let owner = Key::generate(dir.path(), "owner", "ed25519");
    let ledger_key = ledger(&Key::generate(dir.path(), "ledger", "ed25519"));
    let mut signers = signer_document(vec![owner.person(OWNER, &["rules"])]);
    signers["signatures"] = json!([owner.entry(OWNER, &signers)]);
    let signers = SignerList::verify_first(&document(&signers), OWNER, &ledger_key).unwrap();
    let mut initial = defaults(1);
    initial["signatures"] = json!([owner.entry(OWNER, &initial)]);
    let initial = document(&initial);
    signers.verify_rules(&initial, None).unwrap();

    let mut replacement = defaults(1);
    replacement["replaces"] = json!(document_hash(initial.value()).unwrap());
    replacement["bands"] = json!({"short_lease": "16m", "small_reach": 2, "wide_reach": 26});
    replacement["signatures"] = json!([owner.entry(OWNER, &replacement)]);
    let replacement = document(&replacement);
    signers.verify_rules(&replacement, Some(&initial)).unwrap();
    let old = BandThresholds::from_authenticated_defaults(&initial).unwrap();
    let new = BandThresholds::from_authenticated_defaults(&replacement).unwrap();

    let vector = decode_signing_draft(
        &fs::read_to_string(".adf-spec/spec/conformance/core/ban-unregistered-address.yaml")
            .unwrap(),
    )
    .unwrap();
    let request = document(&vector["request"]);
    let catalog = Catalog::default();
    let target = ResolvedTarget::UnregisteredAddress("203.0.113.40".parse().unwrap());
    let counted = count_findings(&catalog, &request, target, |_| None);
    for (lease, count, before, after) in [
        ("16m", 1u8, ModerateFallback, ShortAutomaticUndo),
        ("15m", 2, ModerateFallback, ShortAutomaticUndo),
        ("16m", 26, WideReach, ModerateFallback),
        ("16m", 27, WideReach, WideReach),
        ("none", 1, ModerateFallback, ModerateFallback),
    ] {
        let mut declaration = vector["catalog"][0].clone();
        declaration["lease"] = json!(lease);
        let action = ActionType::from_authenticated(document(&declaration)).unwrap();
        let reach = Reach::Known {
            count: count.into(),
            highest_criticality: 0,
        };
        for (thresholds, expected) in [(&old, before), (&new, after)] {
            let result = grade_regret(
                &action,
                target,
                &reach,
                &counted,
                Strength::Single,
                thresholds,
            );
            assert_eq!(result.predicate, expected, "{lease} at reach {count}");
        }
    }
}

#[test]
fn bootstrap_and_rotation_use_installer_and_pre_change_authority() {
    let dir = disposable();
    let owner = Key::generate(dir.path(), "owner", "ed25519");
    let second = Key::generate(dir.path(), "second", "ecdsa");
    let rotated = Key::generate(dir.path(), "rotated", "ed25519");
    let ledger_key = ledger(&Key::generate(dir.path(), "ledger", "ed25519"));
    let mut first = signer_document(vec![
        owner.person(OWNER, &["rules"]),
        second.person(SECOND, &["rules"]),
    ]);
    first["signatures"] = json!([second.entry(SECOND, &first)]);
    assert!(matches!(
        SignerList::verify_first(&document(&first), OWNER, &ledger_key),
        Err(SignatureError::MissingSignature(id)) if id == OWNER
    ));
    first["signatures"] = json!([second.entry(OWNER, &first)]);
    assert!(matches!(
        SignerList::verify_first(&document(&first), OWNER, &ledger_key),
        Err(SignatureError::InvalidSignature)
    ));
    first["signatures"] = json!([owner.entry(OWNER, &first)]);
    let current = SignerList::verify_first(&document(&first), OWNER, &ledger_key).unwrap();

    let mut current_defaults = defaults(2);
    current_defaults["signatures"] = json!([owner.entry(OWNER, &current_defaults)]);
    let current_defaults = document(&current_defaults);
    assert_eq!(current.verify_rules(&current_defaults, None), Ok(()));

    let mut lowered = defaults(1);
    lowered["replaces"] = json!(document_hash(current_defaults.value()).unwrap());
    lowered["signatures"] = json!([owner.entry(OWNER, &lowered)]);
    assert_eq!(
        current.verify_rules(&document(&lowered), Some(&current_defaults)),
        Err(SignatureError::BelowThreshold {
            valid: 1,
            needed: 2
        })
    );

    let mut successor = signer_document(vec![
        rotated.person(OWNER, &["rules"]),
        second.person(SECOND, &["rules"]),
    ]);
    successor["replaces"] = json!(document_hash(&first).unwrap());
    successor["signatures"] = json!([
        rotated.entry(OWNER, &successor),
        second.entry(SECOND, &successor)
    ]);
    assert!(matches!(
        current.verify_successor(&document(&successor), Some(&current_defaults)),
        Err(SignatureError::BelowThreshold {
            valid: 1,
            needed: 2
        })
    ));
    successor["signatures"] = json!([
        owner.entry(OWNER, &successor),
        second.entry(SECOND, &successor)
    ]);
    let current = current
        .verify_successor(&document(&successor), Some(&current_defaults))
        .unwrap();
    let mut candidate = grant(&[OWNER, SECOND]);
    candidate["signatures"] = json!([
        owner.entry(OWNER, &candidate),
        second.entry(SECOND, &candidate)
    ]);
    assert_eq!(current.count_rule_signatures(&document(&candidate)), Ok(1));
    candidate["signatures"][0] = rotated.entry(OWNER, &candidate);
    assert_eq!(
        current.verify_rules(&document(&candidate), Some(&current_defaults)),
        Ok(())
    );
}

#[test]
fn grant_quorum_uses_signed_names_roles_and_distinct_people() {
    let dir = disposable();
    let owner = Key::generate(dir.path(), "owner", "ed25519");
    let second = Key::generate(dir.path(), "second", "ed25519");
    let approver = Key::generate(dir.path(), "approver", "ed25519");
    let outside = Key::generate(dir.path(), "outside", "ed25519");
    let ledger_key = ledger(&Key::generate(dir.path(), "ledger", "ed25519"));
    let mut first = signer_document(vec![
        owner.person(OWNER, &["rules"]),
        second.person(SECOND, &["rules"]),
        approver.person(APPROVER, &["approvals"]),
        outside.person(OUTSIDE, &["rules"]),
    ]);
    first["signatures"] = json!([owner.entry(OWNER, &first)]);
    let current = SignerList::verify_first(&document(&first), OWNER, &ledger_key).unwrap();
    let mut defaults = defaults(2);
    defaults["signatures"] = json!([owner.entry(OWNER, &defaults)]);
    let defaults = document(&defaults);

    let mut candidate = grant(&[OWNER, APPROVER]);
    candidate["signatures"] = json!([
        owner.entry(OWNER, &candidate),
        approver.entry(APPROVER, &candidate),
        outside.entry(OUTSIDE, &candidate),
        second.entry(SECOND, &candidate)
    ]);
    assert_eq!(
        current.verify_rules(&document(&candidate), Some(&defaults)),
        Err(SignatureError::BelowThreshold {
            valid: 1,
            needed: 2
        })
    );
    let before = document_hash(&candidate).unwrap();
    let accepted_id = candidate["id"].clone();
    let mut duplicate = candidate.clone();
    duplicate["signatures"]
        .as_array_mut()
        .unwrap()
        .push(candidate["signatures"][0].clone());
    assert_eq!(
        current.count_rule_signatures(&document(&duplicate)),
        Err(SignatureError::DuplicateSigner(OWNER.into()))
    );

    candidate["signers"] = json!([OWNER, APPROVER, SECOND]);
    assert_eq!(candidate["id"], accepted_id);
    assert_ne!(document_hash(&candidate).unwrap(), before);
    assert_eq!(current.count_rule_signatures(&document(&candidate)), Ok(0));

    candidate["id"] = json!("new-grant");
    candidate["signatures"] = json!([
        owner.entry(OWNER, &candidate),
        second.entry(SECOND, &candidate)
    ]);
    assert_eq!(
        current.verify_rules(&document(&candidate), Some(&defaults)),
        Ok(())
    );
    candidate["state"] = json!("revoked");
    assert_eq!(
        current.verify_rules(&document(&candidate), Some(&defaults)),
        Ok(())
    );
    candidate["level"] = json!("A3");
    assert_eq!(current.count_rule_signatures(&document(&candidate)), Ok(0));
}

#[test]
fn signatures_bind_canonical_bytes_namespace_and_key_role() {
    let dir = disposable();
    let owner = Key::generate(dir.path(), "owner", "ed25519");
    let approver = Key::generate(dir.path(), "approver", "ecdsa");
    let ledger_signer = Key::generate(dir.path(), "ledger", "ed25519");
    let ledger_key = ledger(&ledger_signer);
    let mut first = signer_document(vec![
        owner.person(OWNER, &["rules"]),
        approver.person(APPROVER, &["approvals"]),
    ]);
    first["signatures"] = json!([owner.entry(OWNER, &first)]);
    let current = SignerList::verify_first(&document(&first), OWNER, &ledger_key).unwrap();

    let mut candidate = grant(&[OWNER]);
    let canonical = canonical_document(&candidate).unwrap();
    for armored in [
        owner.sign(canonical.as_bytes(), "other"),
        owner.sign(document_hash(&candidate).unwrap().as_bytes(), "adf"),
        ledger_signer.sign(canonical.as_bytes(), "adf"),
    ] {
        candidate["signatures"] = json!([{"signer":OWNER,"signature":armored}]);
        assert_eq!(current.count_rule_signatures(&document(&candidate)), Ok(0));
    }

    let mut approval = json!({
        "kind":"approval","spec":"adf/0.1","decision":HASH,"request_hash":HASH,
        "approver":APPROVER,"answer":"approve","decided":"2026-12-12T14:36:40Z"
    });
    approval["signature"] =
        json!(approver.sign(canonical_document(&approval).unwrap().as_bytes(), "adf"));
    assert_eq!(
        current.verify_approval(&document(&approval), [APPROVER]),
        Ok(())
    );
    assert_eq!(
        current.verify_approval(&document(&approval), [OWNER]),
        Err(SignatureError::UnauthorizedSigner(APPROVER.into()))
    );

    let mut evidence = json!({
        "kind":"evidence","spec":"adf/0.1","sequence":1,"previous":null,"event":"approved",
        "decision":HASH,"recorded":"2026-12-12T14:36:42Z","document":approval
    });
    evidence["signature"] =
        json!(ledger_signer.sign(canonical_document(&evidence).unwrap().as_bytes(), "adf"));
    assert_eq!(ledger_key.verify_evidence(&document(&evidence)), Ok(()));
    assert_eq!(
        ledger(&owner).verify_evidence(&document(&evidence)),
        Err(SignatureError::InvalidSignature)
    );

    approval["answer"] = json!("reject");
    assert_eq!(
        current.verify_approval(&document(&approval), [APPROVER]),
        Err(SignatureError::InvalidSignature)
    );
    approval["approver"] = json!(OWNER);
    approval["signature"] =
        json!(owner.sign(canonical_document(&approval).unwrap().as_bytes(), "adf"));
    assert_eq!(
        current.verify_approval(&document(&approval), [OWNER]),
        Err(SignatureError::UnauthorizedSigner(OWNER.into()))
    );

    evidence["document"]["signature"] = approval["signature"].clone();
    assert_eq!(
        ledger_key.verify_evidence(&document(&evidence)),
        Err(SignatureError::InvalidSignature)
    );

    first["people"]
        .as_array_mut()
        .unwrap()
        .push(ledger_signer.person(SECOND, &["rules"]));
    first["signatures"] = json!([owner.entry(OWNER, &first)]);
    assert!(matches!(
        SignerList::verify_first(&document(&first), OWNER, &ledger_key),
        Err(SignatureError::LedgerKeyInSignerList)
    ));
    first["people"][2] = owner.person(SECOND, &["rules"]);
    first["people"][2]["key"] = json!(format!("{} additional-comment", owner.public));
    first["signatures"] = json!([owner.entry(OWNER, &first)]);
    assert!(
        matches!(SignerList::verify_first(&document(&first), OWNER, &ledger_key),
        Err(SignatureError::SharedSignerKey(id)) if id == SECOND)
    );
    first["people"][2] = approver.person(OWNER, &["approvals"]);
    first["signatures"] = json!([owner.entry(OWNER, &first)]);
    assert!(
        matches!(SignerList::verify_first(&document(&first), OWNER, &ledger_key),
        Err(SignatureError::DuplicatePerson(id)) if id == OWNER)
    );
}

#[test]
fn cli_emits_the_exact_bytes_used_by_external_openssh() {
    let dir = disposable();
    let owner = Key::generate(dir.path(), "owner", "ed25519");
    let ledger_key = ledger(&Key::generate(dir.path(), "ledger", "ed25519"));
    let mut candidate = signer_document(vec![owner.person(OWNER, &["rules"])]);
    candidate.as_object_mut().unwrap().remove("signatures");
    let draft = dir.path().join("draft.yaml");
    fs::write(&draft, serde_yaml_ng::to_string(&candidate).unwrap()).unwrap();
    let binary = env!("CARGO_BIN_EXE_homefield");
    let from_file = checked(Command::new(binary).arg("canonicalize").arg(&draft)).stdout;
    assert_eq!(
        from_file,
        canonical_document(&candidate).unwrap().as_bytes()
    );
    assert!(!from_file.ends_with(b"\n"));
    let from_stdin = checked(
        Command::new(binary)
            .args(["canonicalize", "-"])
            .stdin(fs::File::open(&draft).unwrap()),
    );
    assert_eq!(from_file, from_stdin.stdout);

    let armored = owner.sign(&from_file, "adf");
    let signature_path = dir.path().join("draft.sig");
    fs::write(&signature_path, &armored).unwrap();
    let allowed = dir.path().join("allowed_signers");
    fs::write(&allowed, format!("{OWNER} {}\n", owner.public)).unwrap();
    let mut verify = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(allowed)
        .args(["-I", OWNER, "-n", "adf", "-s"])
        .arg(signature_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    verify.stdin.take().unwrap().write_all(&from_file).unwrap();
    let result = verify.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );

    candidate["signatures"] = json!([{"signer":OWNER,"signature":armored}]);
    fs::write(&draft, serde_yaml_ng::to_string(&candidate).unwrap()).unwrap();
    let validated = checked(Command::new(binary).arg("validate").arg(&draft));
    assert_eq!(validated.stdout, b"valid adf/0.1 signers\n");
    assert_eq!(
        checked(Command::new(binary).arg("canonicalize").arg(&draft)).stdout,
        from_file
    );
    SignerList::verify_first(&document(&candidate), OWNER, &ledger_key).unwrap();
}

#[path = "support/compiler.rs"]
mod compiler;

#[test]
fn cli_exports_and_verifies_a_committed_decision_with_public_keys() {
    use homefield::{
        gate::decide::{PolicyUnavailable, RequestInput, RuntimeSnapshot},
        ledger::{Attribution, GateRequest, Ledger},
    };

    let dir = disposable();
    let owner = Key::generate(dir.path(), "owner", "ed25519");
    let evidence_key = Key::generate(dir.path(), "evidence", "ed25519");
    let mut list = signer_document(vec![owner.person(OWNER, &["rules", "approvals"])]);
    list["signatures"] = json!([owner.entry(OWNER, &list)]);
    let signers =
        SignerList::verify_first(&document(&list), OWNER, &ledger(&evidence_key)).unwrap();
    let records = dir.path().join("records");
    let initial_signers = dir.path().join("signers.json");
    fs::write(&initial_signers, list.to_string()).unwrap();
    fs::create_dir(&records).unwrap();
    let mut writer = Ledger::open(
        &records,
        &signers,
        ssh_key::PrivateKey::read_openssh_file(&evidence_key.path).unwrap(),
    )
    .unwrap();
    let signed = writer
        .decide(
            GateRequest::<false> {
                now: "2026-12-12T14:31:09Z".parse().unwrap(),
                policy: Err(PolicyUnavailable::Signers),
                request: RequestInput::Yaml("kind: [malformed"),
                runtime: RuntimeSnapshot {
                    pause: Some(true),
                    hourly_count: None,
                    ledger_writable: true,
                    rechecks: &Default::default(),
                },
                asking: None,
            },
            &Attribution {
                agent: "agent:responder",
                model: "fixture",
                harness: "test 1",
                settings_digest: HASH,
                tokens: 0,
                seconds: 0,
            },
            || panic!("unreadable mandatory policy must bypass the estate"),
            |_| panic!("unreadable mandatory policy must bypass findings"),
        )
        .unwrap();
    drop(writer);

    let public_key = evidence_key.path.with_extension("pub");
    let output = checked(
        Command::new(env!("CARGO_BIN_EXE_homefield"))
            .args(["ledger-export", "a9"])
            .arg(&records)
            .arg(&public_key),
    );
    let exported = crate::parse_document(std::str::from_utf8(&output.stdout).unwrap()).unwrap();
    assert_eq!(exported.value(), signed.value());
    assert_eq!(exported.value()["document"]["refusal"], "policy_unreadable");

    let output = checked(
        Command::new(env!("CARGO_BIN_EXE_homefield"))
            .args(["ledger-export", "ocsf"])
            .arg(&records)
            .arg(&public_key),
    );
    assert!(output.stdout.is_empty());

    let verify = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_homefield"));
        command
            .arg("ledger-verify")
            .arg(&records)
            .arg(&public_key)
            .arg(&initial_signers)
            .arg(OWNER);
        command
    };
    let output = checked(&mut verify());
    let output = String::from_utf8(output.stdout).unwrap();
    let head = document_hash(signed.value()).unwrap();
    assert!(output.contains(&head));
    assert!(output.contains("Suffix completeness cannot be established"));
    let output = checked(verify().args(["--head", &head]));
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("Head matches")
    );

    fs::remove_file(records.join("00000000000000000001.json")).unwrap();
    let output = verify().args(["--head", &head]).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("absent from the valid local chain")
    );
}
