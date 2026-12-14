use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, de::DeserializeOwned};
use serde_yaml_ng::Value;

const RECOVERY: &str =
    "Run `env -u ADF_SPEC_SOURCE -u ADF_SPEC_COMMIT scripts/fetch-spec.sh` from the checkout root.";

#[derive(Deserialize)]
struct Pin {
    version: String,
    commit: String,
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    kind: String,
    spec: String,
    uses: String,
    #[serde(flatten)]
    sections: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
struct HashAnswers {
    kind: String,
    spec: String,
    answers: Vec<HashAnswer>,
}

#[derive(Deserialize)]
struct HashAnswer {
    name: String,
    of: HashKind,
    input: Value,
    canonical: String,
    hash: String,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum HashKind {
    Document,
    RequestHash,
    PolicyDigest,
    PolicyDigestMembership,
    ToolDefinition,
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn read_yaml<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    serde_yaml_ng::from_str(&read_text(path)?)
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn yaml_paths(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let describe = |error| format!("{}: {error}", dir.display());
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).map_err(describe)? {
        let path = entry.map_err(describe)?.path();
        if path.extension().is_some_and(|ext| ext == "yaml") {
            paths.push(path);
        }
    }
    paths.sort_unstable();
    Ok(paths)
}

fn check_version(cache: &Path, version: &str) -> Result<(), String> {
    let path = cache.join("VERSION");
    let contents = read_text(&path)?;
    let found = contents.trim_end_matches('\n');
    if found != version {
        return Err(format!(
            "{}: expected VERSION {version}, found {found:?}",
            path.display()
        ));
    }
    Ok(())
}

fn check_core_vectors(core: &Path) -> Result<(), String> {
    let paths = yaml_paths(core)?;
    let mut ids = BTreeSet::new();
    for path in paths {
        let vector: Vector = read_yaml(&path)?;
        if vector.kind != "vector" || vector.spec != "adf/0.1" || vector.uses != "core" {
            return Err(format!(
                "{}: expected an adf/0.1 core vector",
                path.display()
            ));
        }
        for section in [
            "title",
            "note",
            "catalog",
            "finding_classes",
            "defaults",
            "grants",
            "estate",
            "findings",
        ] {
            if !vector.sections.contains_key(section) {
                return Err(format!(
                    "{}: missing vector field {section}",
                    path.display()
                ));
            }
        }
        for section in ["state", "request", "expected"] {
            let nonempty_map = vector
                .sections
                .get(section)
                .and_then(Value::as_mapping)
                .is_some_and(|mapping| !mapping.is_empty());
            if !nonempty_map {
                return Err(format!(
                    "{}: vector field {section} must be a nonempty map",
                    path.display()
                ));
            }
        }
        if vector.id.is_empty() || !ids.insert(vector.id) {
            return Err(format!("{}: empty or duplicate vector ID", path.display()));
        }
    }
    if ids.len() != 49 {
        return Err(format!(
            "{}: expected 49 core vectors, found {}",
            core.display(),
            ids.len()
        ));
    }
    Ok(())
}

fn check_hash_answers(path: &Path) -> Result<(), String> {
    let fixture: HashAnswers = read_yaml(path)?;
    if fixture.kind != "hash_answers" || fixture.spec != "adf/0.1" {
        return Err(format!("{}: expected adf/0.1 hash answers", path.display()));
    }
    let mut names = BTreeSet::new();
    let mut l10 = 0;
    for answer in &fixture.answers {
        if answer.name.is_empty() || !names.insert(&answer.name) {
            return Err(format!(
                "{}: empty or duplicate answer name",
                path.display()
            ));
        }
        if !matches!(answer.input, Value::Mapping(_) | Value::Sequence(_)) {
            return Err(format!(
                "{}: input for answer {} must be a map or list",
                path.display(),
                answer.name
            ));
        }
        let valid_hash = answer.hash.strip_prefix("sha256:").is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        });
        if !valid_hash {
            return Err(format!(
                "{}: hash for answer {} must be sha256: followed by 64 lowercase hexadecimal digits",
                path.display(),
                answer.name
            ));
        }
        if answer.canonical.is_empty() {
            return Err(format!(
                "{}: empty canonical form for answer {}",
                path.display(),
                answer.name
            ));
        }
        if answer.of == HashKind::ToolDefinition {
            l10 += 1;
        }
    }
    let core = fixture.answers.len() - l10;
    if (core, l10) != (11, 1) {
        return Err(format!(
            "{}: expected 11 core and one L10 answer, found {core} core and {l10} L10",
            path.display()
        ));
    }
    Ok(())
}

fn check_cache(cache: &Path, version: &str) -> Result<(), String> {
    let conformance = cache.join("spec/conformance");
    check_version(cache, version)
        .and_then(|()| check_core_vectors(&conformance.join("core")))
        .and_then(|()| check_hash_answers(&conformance.join("hashes.yaml")))
        .map_err(|error| format!("{error}\n{RECOVERY}"))
}

#[test]
fn pinned_corpus_is_available() {
    // Cargo runs integration tests from the package root, even with shared build artifacts.
    let pin_path = Path::new("adf-spec.toml");
    let pin: Pin = toml::from_str(&read_text(pin_path).expect("read adf-spec.toml"))
        .expect("parse adf-spec.toml");
    assert!(
        pin.commit.len() == 64 && pin.commit.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "adf-spec.toml must contain a full SHA-256 commit ID"
    );
    check_cache(Path::new(".adf-spec"), &pin.version).unwrap_or_else(|error| panic!("{error}"));
}

#[test]
fn empty_cache_has_recovery_instruction() {
    let cache = tempfile::tempdir().expect("create empty cache");
    let error = check_cache(cache.path(), "0.1.1").expect_err("empty cache passed");
    assert!(error.contains("VERSION"), "{error}");
    assert!(error.contains(RECOVERY), "{error}");
}

#[test]
fn mismatched_version_has_recovery_instruction() {
    let cache = tempfile::tempdir().expect("create trial cache");
    fs::write(cache.path().join("VERSION"), "0.1.0\n").expect("write trial VERSION");
    let error = check_cache(cache.path(), "0.1.1").expect_err("trial cache passed");
    assert!(error.contains("expected VERSION 0.1.1"), "{error}");
    assert!(error.contains(RECOVERY), "{error}");
}

fn copy_fixture(source: &Path, destination: &Path) -> std::io::Result<()> {
    // Scratch fixtures need to be writable even when the fetched files are read-only.
    fs::write(destination, fs::read(source)?)
}

fn copy_pinned_cache() -> tempfile::TempDir {
    let source = Path::new(".adf-spec");
    let cache = tempfile::tempdir().expect("create disposable cache");
    let conformance = Path::new("spec/conformance");
    let core = conformance.join("core");
    let target_core = cache.path().join(&core);
    fs::create_dir_all(&target_core).expect("create disposable vector directory");
    copy_fixture(&source.join("VERSION"), &cache.path().join("VERSION")).expect("copy VERSION");
    copy_fixture(
        &source.join(conformance).join("hashes.yaml"),
        &cache.path().join(conformance).join("hashes.yaml"),
    )
    .expect("copy known answers");
    for path in yaml_paths(&source.join(core)).expect("list published vectors") {
        let name = path.file_name().expect("vector file name");
        copy_fixture(&path, &target_core.join(name)).expect("copy vector");
    }
    cache
}

#[test]
fn truncated_core_vector_has_recovery_instruction() {
    let cache = copy_pinned_cache();
    let core = cache.path().join("spec/conformance/core");
    let name = "defaults-unreadable-while-paused.yaml";
    let path = core.join(name);
    let complete = read_text(&path).expect("read copied vector");
    assert_eq!(yaml_paths(&core).expect("list copied vectors").len(), 49);

    for section in ["state", "request", "expected"] {
        let heading = format!("\n{section}:");
        let (truncated, _) = complete
            .split_once(&heading)
            .expect("find top-level section");
        for ending in [String::new(), heading.clone(), format!("{heading} {{}}")] {
            fs::write(&path, format!("{truncated}{ending}\n"))
                .expect("truncate only the copied vector");
            let error = check_cache(cache.path(), "0.1.1").expect_err("truncated vector passed");
            assert!(error.contains(name), "{error}");
            assert!(error.contains(section), "{error}");
            assert!(error.contains(RECOVERY), "{error}");
        }
    }
}

#[test]
fn known_answer_requires_input() {
    let cache = copy_pinned_cache();
    let path = cache.path().join("spec/conformance/hashes.yaml");
    let mut fixture: Value = read_yaml(&path).expect("read copied answers");
    let grant = fixture["answers"][0]
        .as_mapping_mut()
        .expect("grant answer is a map");
    assert_eq!(grant["name"], "grant");
    assert!(grant.remove("input").is_some(), "grant input exists");
    fs::write(&path, serde_yaml_ng::to_string(&fixture).unwrap()).expect("write missing input");

    let error = check_cache(cache.path(), "0.1.1").expect_err("missing input passed");
    assert!(error.contains("hashes.yaml"), "{error}");
    assert!(error.contains("input"), "{error}");
    assert!(error.contains(RECOVERY), "{error}");

    fixture["answers"][0]["input"] = Value::Null;
    fs::write(&path, serde_yaml_ng::to_string(&fixture).unwrap()).expect("write null input");
    let error = check_cache(cache.path(), "0.1.1").expect_err("null input passed");
    assert!(error.contains("input"), "{error}");
}

#[test]
fn known_answer_rejects_mixed_case_digest() {
    let cache = copy_pinned_cache();
    let path = cache.path().join("spec/conformance/hashes.yaml");
    let mut fixture: Value = read_yaml(&path).expect("read copied answers");
    let hash = &mut fixture["answers"][0]["hash"];
    let published = hash.as_str().expect("published hash string");
    let offset = published
        .strip_prefix("sha256:")
        .expect("published hash prefix")
        .find(|digit| matches!(digit, 'a'..='f'))
        .expect("a lowercase hex letter")
        + "sha256:".len();
    let mut mixed_case = published.to_owned();
    mixed_case[offset..=offset].make_ascii_uppercase();
    *hash = Value::String(mixed_case);
    fs::write(&path, serde_yaml_ng::to_string(&fixture).unwrap()).expect("write mixed-case hash");

    let error = check_cache(cache.path(), "0.1.1").expect_err("mixed-case hash passed");
    assert!(error.contains("hashes.yaml"), "{error}");
    assert!(error.contains("grant"), "{error}");
    assert!(error.contains("lowercase hexadecimal"), "{error}");
    assert!(error.contains(RECOVERY), "{error}");
}
