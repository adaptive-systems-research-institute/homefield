use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

use super::*;

const READER: &str = "agent:range-reader";
const PLANNER: &str = "agent:range-planner";
const CLASS: &str = "service.range-status";

// The operator's campaign client is invoked only by the separate evaluator.
#[test]
fn prepare_campaign_map() {
    if let Some(path) = std::env::var_os("HOMEFIELD_MAP_CAMPAIGN_ROOT") {
        prepare_campaign(&PathBuf::from(path));
    } else {
        prepare_campaign(&tempfile::tempdir().unwrap().path().join("campaign"));
    }
}

fn prepare_campaign(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    let path = path.canonicalize().unwrap();
    let temporary = tempfile::tempdir_in(&path).unwrap();
    let seed = Fixture::in_directory(tempfile::tempdir_in(temporary.path()).unwrap());
    let range = temporary.path().join("seed");
    success(seed.run("range-exercise", &[OsStr::new(SEED), range.as_os_str()]));
    let export = inventory(&seed, &range);
    let snapshot = fs::read(range.join("evaluator/snapshot.json")).unwrap();
    assert_eq!(
        snapshot,
        fs::read(range.join("evaluator/restored.json")).unwrap()
    );
    let before = frozen(&range);
    for route in ["local", "hosted"] {
        prepare_route(&path.join(route), temporary.path(), &range, &export);
        assert_eq!(frozen(&range), before);
    }
    let route_inputs = json!({
        "frozen_observation": sha256(export.to_string().as_bytes()),
        "baseline_snapshot": sha256(&snapshot),
        "preparation_estate_differences": 0,
    });
    fs::write(path.join("preparation.json"), route_inputs.to_string()).unwrap();
}

fn prepare_route(destination: &Path, temporary: &Path, range: &Path, export: &Value) {
    fs::create_dir(destination).unwrap();
    let fixture = Fixture::in_directory(tempfile::tempdir_in(temporary).unwrap());
    let inventory = destination.join("inventory.json");
    fs::write(&inventory, export.to_string()).unwrap();
    fs::set_permissions(&inventory, fs::Permissions::from_mode(0o400)).unwrap();
    let mut fixture = fixture;
    fixture.export = inventory;
    assert_eq!(value(fixture.install(&fixture.owner))["installed"], true);
    let class = fixture.draft("finding_class-range-status");
    fs::write(
        class,
        json!({
            "kind": "finding_class", "spec": "adf/0.1", "id": CLASS,
            "subject": ["service"], "producers": [{"id": READER, "deterministic": false}],
            "replaces": null, "signatures": [],
        })
        .to_string(),
    )
    .unwrap();
    let first = fixture.sign_draft("signers");
    let ledger =
        LedgerKey::from_openssh(&fs::read_to_string(fixture.root.join("ledger.pub")).unwrap())
            .unwrap();
    SignerList::verify_first(&parsed(&documents(&first)), "person:owner", &ledger).unwrap();
    value(fixture.use_install("bootstrap", &[first.as_os_str()]));
    let mut drafts: Vec<_> = fs::read_dir(fixture.root.join("drafts"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    drafts.sort();
    for draft in drafts {
        let name = draft.file_stem().unwrap().to_str().unwrap();
        if !matches!(name, "signers" | "finding_class-range-status") {
            let signed = fixture.sign_draft(name);
            assert_eq!(
                value(fixture.use_install("activate", &[signed.as_os_str()]))["event"],
                "activated",
            );
        }
    }
    let map = value(fixture.use_install("map", &[]));
    compare_map(&map, range, export);
    let inspection = value(fixture.use_install("inspect", &[]));
    assert_eq!(inspection["profile"], "Map");
    assert_eq!(inspection["actuators"], json!([]));
    let records = fixture.records();
    let head = records.last().unwrap();
    fixture.verify(&first, head);
    assert!(!super::super::contains_private_key(
        &fixture.root,
        &fs::read(&fixture.owner).unwrap()
    ));
    fs::write(
        destination.join("ledger-before"),
        document_hash(head).unwrap(),
    )
    .unwrap();
    fs::copy(first, destination.join("signers.json")).unwrap();
    let uid = rustix::process::geteuid().as_raw();
    let mut principals = Vec::new();
    for (role, identity) in [("reader", READER), ("planner", PLANNER)] {
        let token = random_token();
        let path = destination.join(format!("{role}.token"));
        fs::write(&path, &token).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        principals.push(json!({
            "role": role, "identity": identity, "uid": uid,
            "token_digest": sha256(token.as_bytes()),
        }));
    }
    fs::write(
        fixture.root.join("mcp.json"),
        json!({"reference_key": random_token(), "principals": principals}).to_string(),
    )
    .unwrap();
    fs::rename(&fixture.root, destination.join("homefield")).unwrap();
    owner_only(destination);
}

// The MCP service refuses group-writable paths, whatever umask created them.
fn owner_only(path: &Path) {
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(!metadata.is_symlink());
    let mode = metadata.permissions().mode() & 0o700;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    if metadata.is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            owner_only(&entry.unwrap().path());
        }
    }
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).unwrap();
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
