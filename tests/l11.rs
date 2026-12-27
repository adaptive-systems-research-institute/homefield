//! Homefield candidate cases for L11 and the core-only format boundary.

use homefield::{
    estate::store::EstateStore,
    formats::{Kind, Problem, decode_signing_draft, parse_document_as},
};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("vectors/later/l11/inventory.yaml");

fn inventory() -> Value {
    decode_signing_draft(FIXTURE).unwrap()
}

#[test]
fn asset_schema_follows_l11_selection() {
    let fixture = inventory();
    let mut asset = fixture["assets"][0].clone();
    let directory = tempfile::tempdir().unwrap();
    let store = EstateStore::open(directory.path()).unwrap();
    let parse = |asset: &Value| parse_document_as(&asset.to_string(), Kind::Asset);
    for flag in [json!(true), json!(false), json!("true"), Value::Null] {
        asset["decoy"] = flag.clone();
        let parsed = parse(&asset);
        if cfg!(feature = "l11") && flag.is_boolean() {
            assert_eq!(parsed.unwrap().value()["decoy"], flag);
        } else {
            let error = parsed.unwrap_err();
            assert_eq!(error.field, "/decoy");
            assert_eq!(
                error.problem,
                if cfg!(feature = "l11") {
                    Problem::Invalid
                } else {
                    Problem::Unsupported
                }
            );
        }
    }
    let result = store.import(FIXTURE);
    if cfg!(feature = "l11") {
        let at = result.unwrap();
        let map = store.snapshot(at).unwrap().unwrap();
        assert!(map.asset("service:marker", at).unwrap().is_decoy());

        asset["type"] = json!("outside_address");
        asset["decoy"] = json!(true);
        assert_eq!(parse(&asset).unwrap_err().field, "/decoy");
        asset["type"] = json!("service");
        asset["facts"] = json!([{
            "name": "decoy", "value": false, "source": "source:inventory",
            "confirmed": fixture["observed"], "fresh_for": "1h"
        }]);
        assert_eq!(parse(&asset).unwrap_err().field, "/facts/0/name");
    } else {
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        // Simulate opening the committed revision after disabling L11.
        std::fs::write(directory.path().join("2026-12-27T12:00:00Z.json"), FIXTURE).unwrap();
        assert!(
            store
                .snapshot_at("2026-12-27T12:00:00Z".parse().unwrap())
                .is_err()
        );
    }
    assert!(parse(&fixture["assets"][1]).is_ok());
}

#[cfg(feature = "l11")]
mod enabled {
    use super::{Value, decode_signing_draft, inventory, json};
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::Arc,
    };

    use chrono::{DateTime, Utc};
    use homefield::{
        catalog::{Catalog, Recheck},
        formats::{Kind, parse_document_as},
        later::l11::{
            CONTACT_CLASS, CONTACT_CLASS_PROPOSAL, CONTACT_PRODUCER,
            inventory::{DecoyInventory, InventoryGap, PlacementBlock, SkipCoverage},
        },
        sensing::{Collector, ReplayConnector, SensingSnapshot},
    };

    const NOW: &str = "2026-12-27T12:00:00Z";
    const MARKER: &str = "service:marker";
    const BUSINESS: &str = "service:business";
    const WATCH: &str = "source:marker-monitor";
    const ROUTINE: &str = "source:routine";

    fn time() -> DateTime<Utc> {
        NOW.parse().unwrap()
    }

    fn contact() -> Value {
        decode_signing_draft(include_str!("vectors/later/l11/contact.yaml")).unwrap()
    }

    fn routine() -> Value {
        decode_signing_draft(include_str!("vectors/later/l11/routine.yaml")).unwrap()
    }

    fn catalog() -> Catalog {
        // Local candidate replay supplies an authenticated declaration,
        // following the same trust boundary as the core vectors.
        Catalog::from_authenticated([
            parse_document_as(CONTACT_CLASS_PROPOSAL, Kind::FindingClass).unwrap(),
        ])
        .unwrap()
    }

    fn observe(
        inventory: Value,
        contact: Value,
        routine: Value,
        watches: BTreeMap<String, String>,
        at: DateTime<Utc>,
    ) -> SensingSnapshot {
        let stream = ReplayConnector::from_stream(
            &json!([
                {"at": NOW, "source": "source:inventory", "export": inventory},
                {"at": NOW, "source": WATCH, "export": contact},
                {"at": NOW, "source": ROUTINE, "export": routine},
            ])
            .to_string(),
        )
        .unwrap();
        Collector::new(
            "source:inventory".into(),
            [WATCH.into(), ROUTINE.into()].into(),
            BTreeMap::new(),
        )
        .unwrap()
        .watch_owned_decoys(watches)
        .unwrap()
        .poll(&stream, at)
        .unwrap()
    }

    fn watch() -> BTreeMap<String, String> {
        [(MARKER.into(), WATCH.into())].into()
    }

    #[test]
    fn owned_registration_blocks_missing_stale_and_unowned_assets_and_reports_gaps() {
        let snapshot = observe(inventory(), contact(), routine(), watch(), time());
        let map = snapshot.estate().unwrap();
        let owned = BTreeSet::from([MARKER.into(), BUSINESS.into(), "service:absent".into()]);
        let inventory = DecoyInventory::new(map, &owned, time());
        assert_eq!(inventory.placement_ready(MARKER), Ok(()));
        assert_eq!(
            inventory.placement_ready(BUSINESS),
            Err(PlacementBlock::RegistrationMissing)
        );
        assert_eq!(
            inventory.placement_ready("service:absent"),
            Err(PlacementBlock::RegistrationMissing)
        );
        assert_eq!(
            DecoyInventory::new(map, &BTreeSet::new(), time()).placement_ready(MARKER),
            Err(PlacementBlock::OwnershipUnverified)
        );
        let later = time() + chrono::Duration::hours(2);
        assert_eq!(
            DecoyInventory::new(map, &owned, later).placement_ready(MARKER),
            Err(PlacementBlock::RegistrationUnreadable)
        );
        assert!(!map.routine_assets(later).any(|asset| asset.id() == MARKER));
        assert_eq!(
            inventory.coverage_gaps([
                ("verified scanner", SkipCoverage::Verified),
                ("outside indexer", SkipCoverage::Unverified),
            ]),
            vec![InventoryGap {
                consumer: "outside indexer"
            }]
        );
    }

    #[test]
    fn first_party_replay_counts_visits_and_correlates_one_separate_contact() {
        let mut unmarked = inventory();
        unmarked["assets"][0]
            .as_object_mut()
            .unwrap()
            .remove("decoy");
        let without = observe(unmarked, contact(), routine(), watch(), time());
        let with = observe(inventory(), contact(), routine(), watch(), time());
        let visits = |snapshot: &SensingSnapshot| {
            snapshot
                .estate()
                .unwrap()
                .routine_assets(time())
                .filter(|asset| asset.attribute("type") == Some(&json!("service")))
                .map(|asset| asset.id().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(visits(&without), [BUSINESS, MARKER]);
        assert_eq!(visits(&with), [BUSINESS]);
        assert!(without.findings(&catalog()).unwrap().is_empty());
        assert!(with.findings(&Catalog::default()).unwrap().is_empty());
        let catalog = catalog();
        let findings = with.findings(&catalog).unwrap();
        let [finding] = findings.as_slice() else {
            panic!("expected one contact");
        };
        let result = finding.value();
        assert_eq!(result["class"], CONTACT_CLASS);
        assert_eq!(result["subject"], MARKER);
        assert_eq!(result["assets"], json!([MARKER]));
        assert_eq!(result["sources"], json!([WATCH]));
        assert_eq!(result["evidence_ref"], contact()["events"][0]["evidence"]);
        assert_eq!(result["observed"], NOW);
        assert_eq!(with.findings(&catalog).unwrap(), findings);
        let bound = catalog.bind_finding(finding, CONTACT_PRODUCER).unwrap();
        assert_eq!(
            Arc::new(with).checks().recheck(&bound, MARKER, None),
            Recheck::Holds
        );
        let mut altered = result.clone();
        altered["evidence_ref"] = routine()["events"][0]["evidence"].clone();
        let altered = parse_document_as(&altered.to_string(), Kind::Finding).unwrap();
        let bound = catalog.bind_finding(&altered, CONTACT_PRODUCER).unwrap();
        let replayed = Arc::new(observe(inventory(), contact(), routine(), watch(), time()));
        assert_eq!(
            replayed.checks().recheck(&bound, MARKER, None),
            Recheck::NoAnswer
        );
    }

    #[test]
    fn contact_requires_assigned_source_and_current_registration() {
        let mut raw = contact();
        raw["events"][0]["raw"] = json!("fixture payload");
        let mut routine_marker_visit = routine();
        routine_marker_visit["events"][0]["activity"]["asset"] = json!(MARKER);
        let mut absent = inventory();
        absent["assets"].as_array_mut().unwrap().remove(0);
        let catalog = catalog();
        for (name, map, monitor, other, watches, at) in [
            (
                "source not assigned",
                inventory(),
                routine(),
                contact(),
                watch(),
                time(),
            ),
            (
                "ordinary visit",
                inventory(),
                routine_marker_visit,
                routine(),
                watch(),
                time(),
            ),
            ("raw content", inventory(), raw, routine(), watch(), time()),
            (
                "unregistered",
                absent,
                contact(),
                routine(),
                watch(),
                time(),
            ),
            (
                "stale",
                inventory(),
                contact(),
                routine(),
                watch(),
                time() + chrono::Duration::hours(2),
            ),
            (
                "no ownership scope",
                inventory(),
                contact(),
                routine(),
                BTreeMap::new(),
                time(),
            ),
        ] {
            assert!(
                observe(map, monitor, other, watches, at)
                    .findings(&catalog)
                    .unwrap()
                    .is_empty(),
                "{name}"
            );
        }
    }
}

#[test]
fn action_schema_follows_l11_selection() {
    let declarations: Vec<Value> =
        serde_yaml_ng::from_str(include_str!("../src/later/l11/actions.yaml")).unwrap();
    let parse = |document: &Value| parse_document_as(&document.to_string(), Kind::ActionType);
    for declaration in declarations {
        let placing = declaration["id"] == "place_decoy";
        if cfg!(feature = "l11") {
            assert!(parse(&declaration).is_ok());
            for (field, invalid) in [
                ("function", json!("harden")),
                ("target", json!("ip_address")),
                ("arguments", json!({"destination":"address"})),
                ("verb", json!("other")),
                ("lease", if placing { json!("none") } else { json!("1m") }),
                ("fallback", json!("other_action")),
            ] {
                let mut mutant = declaration.clone();
                mutant[field] = invalid;
                let error = parse(&mutant).unwrap_err();
                assert_eq!(error.field, format!("/{field}"));
                assert_eq!(error.problem, Problem::Invalid);
            }
            let mut mutant = declaration;
            mutant["reversibility"]["undo"] = json!("place_decoy");
            assert_eq!(parse(&mutant).unwrap_err().field, "/reversibility/undo");
        } else {
            let error = parse(&declaration).unwrap_err();
            assert_eq!(error.field, "/id");
            assert_eq!(error.problem, Problem::Unsupported);
        }
    }
}
