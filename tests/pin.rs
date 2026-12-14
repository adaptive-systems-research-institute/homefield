use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, de::DeserializeOwned};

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
        let valid_hash = answer.hash.strip_prefix("sha256:").is_some_and(|digest| {
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        });
        if answer.canonical.is_empty() || !valid_hash {
            return Err(format!(
                "{}: incomplete answer {}",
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
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let pin_path = root.join("adf-spec.toml");
    let pin: Pin = toml::from_str(&read_text(&pin_path).expect("read adf-spec.toml"))
        .expect("parse adf-spec.toml");
    assert!(
        pin.commit.len() == 64 && pin.commit.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "adf-spec.toml must contain a full SHA-256 commit ID"
    );
    check_cache(&root.join(".adf-spec"), &pin.version).unwrap_or_else(|error| panic!("{error}"));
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
