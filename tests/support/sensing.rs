use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
    sync::Arc,
};

use chrono::{DateTime, Utc};
use homefield::{
    catalog::{Catalog, Recheck},
    formats::{Document, decode_signing_draft, parse_document},
    sensing::{
        Activity, Collector, Connector, RangeConnector, ReplayConnector,
        SHARED_STORE_CLASS_PROPOSAL, SensingSnapshot,
    },
};
use serde_json::json;

use super::{
    decisions::{Replay, assert_decision, id, published},
    vector_inputs::Inputs,
};

const STREAM: &str = include_str!("../fixtures/sensing/range-replay.yaml");
const NOW: &str = "2026-12-15T00:00:00Z";
const CLEARED: &str = "2026-12-15T00:00:05Z";
const DISCONNECTED: &str = "2026-12-15T00:00:10Z";
const STALE: &str = "2026-12-15T00:00:31Z";
const INVENTORY: &str = "source:inventory";
const FILES: &str = "source:files";
const STORE: &str = "store:object";
const TWIN: &str = "store:build-artifacts";
const READ_SET: [&str; 7] = [
    INVENTORY,
    "source:network",
    "source:hosts",
    "source:identity",
    FILES,
    "source:bridge",
    "source:rollup",
];

fn clock(time: &str) -> DateTime<Utc> {
    time.parse().unwrap()
}

fn collector() -> Collector {
    let sources = READ_SET
        .into_iter()
        .filter(|id| *id != INVENTORY)
        .map(str::to_owned)
        .collect();
    let feeds = BTreeSet::from([FILES.into(), "source:rollup".into()]);
    Collector::new(
        INVENTORY.into(),
        sources,
        BTreeMap::from([(STORE.into(), feeds.clone()), (TWIN.into(), feeds)]),
    )
    .unwrap()
}

fn class() -> Document {
    parse_document(SHARED_STORE_CLASS_PROPOSAL).unwrap()
}

fn catalog() -> Catalog {
    Catalog::from_authenticated([class()]).unwrap()
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Access {
    Read(String),
    DeniedWrite(String),
}

/// The export double records every operation, including a denied write
/// initiated by the test to verify the audit's negative control.
struct Audited<'a> {
    source: &'a dyn Connector,
    log: RefCell<Vec<Access>>,
}

impl Audited<'_> {
    fn write(&self, id: &str) -> io::Result<()> {
        self.log
            .borrow_mut()
            .push(Access::DeniedWrite(id.to_owned()));
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

impl Connector for Audited<'_> {
    fn read(&self, id: &str, at: DateTime<Utc>) -> io::Result<String> {
        self.log.borrow_mut().push(Access::Read(id.to_owned()));
        if !READ_SET.contains(&id) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.source.read(id, at)
    }
}

#[test]
fn connector_contract_matches_range_and_replay_and_performs_only_reads() {
    let now = clock(NOW);
    let replay = ReplayConnector::from_stream(STREAM).unwrap();
    let tmp = tempfile::Builder::new()
        .tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target"))
        .unwrap();
    let files: BTreeMap<_, _> = READ_SET
        .into_iter()
        .map(|id| {
            let path = tmp.path().join(id.strip_prefix("source:").unwrap());
            fs::write(&path, replay.read(id, now).unwrap()).unwrap();
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_readonly(true);
            fs::set_permissions(&path, permissions).unwrap();
            (id.to_owned(), path)
        })
        .collect();
    let disk_snapshot = || {
        files
            .iter()
            .map(|(id, path)| (id.clone(), fs::read(path).unwrap()))
            .collect::<BTreeMap<_, _>>()
    };
    let before = disk_snapshot();
    let range = RangeConnector::new(files.clone());
    assert_eq!(
        range.read("source:unassigned", now).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    let expected = collector().poll(&replay, now).unwrap();
    let audited = Audited {
        source: &range,
        log: RefCell::new(Vec::new()),
    };
    assert_eq!(
        audited.write(FILES).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    let mut collector = collector();
    let actual = collector.poll(&audited, now).unwrap();
    assert_eq!(expected.sources(), actual.sources());
    assert_eq!(
        expected.events().collect::<Vec<_>>(),
        actual.events().collect::<Vec<_>>()
    );
    assert_eq!(
        expected.findings(&catalog()).unwrap(),
        actual.findings(&catalog()).unwrap()
    );
    let assets = |snapshot: &SensingSnapshot| {
        snapshot
            .estate()
            .unwrap()
            .assets(now)
            .map(|asset| {
                (
                    asset.id().to_owned(),
                    asset.criticality(),
                    asset.dependent_count(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(assets(&actual), assets(&expected));
    assert!(assets(&actual).iter().any(|(id, _, _)| id == "data:code"));
    assert_eq!(
        actual
            .estate()
            .unwrap()
            .asset(STORE, now)
            .unwrap()
            .writers()
            .unwrap()
            .len(),
        2
    );
    for kind in ["network", "host", "identity", "file"] {
        assert!(actual.events().any(|(_, event)| match event.activity {
            Activity::Network { .. } => kind == "network",
            Activity::Host { .. } => kind == "host",
            Activity::Identity { .. } => kind == "identity",
            Activity::File { .. } => kind == "file",
            #[cfg(feature = "l11")]
            Activity::DecoyContact { .. } => kind == "decoy_contact",
        }));
    }
    assert_eq!(before, disk_snapshot());

    let ordered_telemetry: BTreeSet<_> =
        READ_SET.into_iter().filter(|id| *id != INVENTORY).collect();
    let reads = std::iter::once(INVENTORY)
        .chain(ordered_telemetry)
        .map(|id| Access::Read(id.to_owned()))
        .collect::<Vec<_>>();
    let mut first_log = vec![Access::DeniedWrite(FILES.into())];
    first_log.extend(reads.iter().cloned());
    assert_eq!(*audited.log.borrow(), first_log);
    // Disconnect the export in the test harness, outside the connector.
    fs::remove_file(&files[FILES]).unwrap();
    let disconnected_before = disk_snapshot_remaining(&files, FILES);
    let disconnected = collector.poll(&audited, clock(DISCONNECTED)).unwrap();
    assert_eq!(
        disconnected.sources()[FILES].read_error,
        Some(io::ErrorKind::NotFound)
    );
    assert_eq!(disconnected.sources()[FILES].last_observed, Some(now));
    assert!(disconnected.sources()[FILES].fresh);
    let expired = collector.poll(&audited, clock(STALE)).unwrap();
    assert!(!expired.sources()[FILES].fresh);
    assert!(
        !expired
            .estate()
            .unwrap()
            .asset(FILES, clock(STALE))
            .unwrap()
            .is_fresh()
    );
    let log = audited.log.borrow();
    assert_eq!(&log[..first_log.len()], first_log);
    assert_eq!(
        &log[first_log.len()..],
        [reads.as_slice(), reads.as_slice()].concat()
    );
    assert_eq!(disconnected_before, disk_snapshot_remaining(&files, FILES));
    assert!(!files[FILES].exists());
}

fn disk_snapshot_remaining(
    files: &BTreeMap<String, std::path::PathBuf>,
    absent: &str,
) -> BTreeMap<String, Vec<u8>> {
    files
        .iter()
        .filter(|(id, _)| *id != absent)
        .map(|(id, path)| (id.clone(), fs::read(path).unwrap()))
        .collect()
}

fn request_input(snapshot_time: &str, subject: &str, findings: &[Document]) -> Inputs {
    let mut model = published("read-on-critical-host");
    model["catalog"][0]["target"] = json!("store");
    model["estate"] = json!([]);
    model["finding_classes"] = json!([class().value()]);
    model["findings"] = json!(findings.iter().map(Document::value).collect::<Vec<_>>());
    model["request"]["target"] = json!(subject);
    model["request"]["findings"] = json!(
        findings
            .iter()
            .map(|finding| &finding.value()["id"])
            .collect::<Vec<_>>()
    );
    model["state"]["now"] = json!(snapshot_time);
    serde_json::from_value(model).unwrap()
}

#[test]
fn registered_exchange_is_rechecked_per_subject_and_per_gate_pass() {
    let replay = ReplayConnector::from_stream(STREAM).unwrap();
    let mut collector = collector();
    let snapshot = Arc::new(collector.poll(&replay, clock(NOW)).unwrap());
    assert!(snapshot.findings(&Catalog::default()).unwrap().is_empty());
    let findings = snapshot.findings(&catalog()).unwrap();
    assert_eq!(findings.len(), 4);
    // The same exchange on the authorized build store is also observable.
    assert!(
        findings
            .iter()
            .any(|finding| finding.value()["subject"] == TWIN)
    );
    assert!(
        findings
            .iter()
            .all(|finding| finding.value()["evidence_ref"] != format!("sha256:{}", "7".repeat(64)))
    );
    let repeated = collector.poll(&replay, clock(NOW)).unwrap();
    assert_eq!(repeated.findings(&catalog()).unwrap(), findings);
    let duplicate = findings
        .iter()
        .find(|finding| finding.value()["evidence_ref"] == format!("sha256:{}", "4".repeat(64)))
        .unwrap();
    assert_eq!(
        duplicate.value()["sources"],
        json!([FILES, "source:rollup"])
    );
    let checks = snapshot.checks();
    let cases = [
        (NOW, STORE, "mechanical", Recheck::Holds),
        (NOW, "store:other", "single", Recheck::NoAnswer),
        (CLEARED, STORE, "single", Recheck::Fails),
        (DISCONNECTED, STORE, "single", Recheck::NoAnswer),
    ];
    for (sequence, (at, subject, expected, answer)) in cases.into_iter().enumerate() {
        let observed = Arc::new(collector.poll(&replay, clock(at)).unwrap());
        let model = request_input(at, subject, std::slice::from_ref(duplicate));
        let fresh_checks = observed.checks();
        let mut request = Replay::new(&model).with_estate(observed.estate().unwrap());
        request.sensing = Some(&fresh_checks);
        let decision = request.run::<false>(id(sequence), None);
        assert_decision(&decision);
        assert_eq!(decision["computed"]["strength"], expected, "{decision}");
        assert_eq!(observed.recheck(subject), answer);
        if at != NOW {
            let mut approval = Replay::new(&model).with_estate(observed.estate().unwrap())
                .with_approval_pass(homefield::gate::decide::ApprovalPass {
                    asking_decision: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    approvals: &[],
                });
            approval.sensing = Some(&checks);
            let second = approval.run::<false>(id(sequence + 4), None);
            assert_decision(&second);
            assert_eq!(second["computed"]["strength"], "single", "{second}");
        }
    }
}

#[test]
fn direct_and_indirect_findings_keep_their_shared_upstream() {
    let replay = ReplayConnector::from_stream(STREAM).unwrap();
    let mut collector = collector();
    let snapshot = collector.poll(&replay, clock(NOW)).unwrap();
    let estate = snapshot.estate().unwrap();
    assert_eq!(
        estate.dependency_ids("source:rollup").collect::<Vec<_>>(),
        ["source:bridge"]
    );
    assert_eq!(
        estate.dependency_ids("source:bridge").collect::<Vec<_>>(),
        [FILES]
    );
    let findings: Vec<_> = snapshot
        .findings(&catalog())
        .unwrap()
        .into_iter()
        .filter(|finding| {
            finding.value()["subject"] == STORE
                && finding.value()["sources"].as_array().unwrap().len() == 1
        })
        .collect();
    assert_eq!(findings.len(), 2);
    let model = request_input(NOW, STORE, &findings);
    let decision = Replay::new(&model)
        .with_estate(estate)
        .run::<false>(id(0), None);
    assert_decision(&decision);
    assert_eq!(decision["computed"]["strength"], "single", "{decision}");
}

#[test]
fn unresolved_intermediate_source_preserves_declared_edges_and_blindness() {
    let mut stream = decode_signing_draft(STREAM).unwrap();
    let frames = stream.as_array_mut().unwrap();
    frames.retain(|entry| entry["source"] != "source:bridge");
    let replay = ReplayConnector::from_stream(&stream.to_string()).unwrap();
    let snapshot = collector().poll(&replay, clock(NOW)).unwrap();
    assert_eq!(snapshot.sources()["source:bridge"].last_observed, None);
    assert!(!snapshot.sources()["source:bridge"].fresh);
    let estate = snapshot.estate().unwrap();
    assert_eq!(
        estate.dependency_ids("source:rollup").collect::<Vec<_>>(),
        ["source:bridge"]
    );
    assert!(
        !estate
            .asset("source:bridge", clock(NOW))
            .unwrap()
            .is_fresh()
    );
}
