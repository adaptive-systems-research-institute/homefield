use chrono::TimeDelta;
use homefield::{authority::canonical::request_hash, ledger::ExecutionRecheck};
use serde::Deserialize;

use super::*;

#[derive(Deserialize)]
struct Matrix {
    paths: Vec<String>,
    masks: Vec<Option<Vec<String>>>,
}

#[tokio::test]
async fn candidate_grant_masks_apply_only_to_authenticated_paths() {
    let cases: Matrix =
        serde_yaml_ng::from_str(include_str!("../vectors/later/l4/origin-matrix.yaml")).unwrap();
    assert_eq!((cases.paths.len(), cases.masks.len()), (4, 17));

    let mut case_count = 0;
    for mask in &cases.masks {
        let fixture = Fixture::with_defaults(
            |_| Vec::new(),
            |defaults| {
                defaults["protected"] = json!([]);
                defaults["matrix"]["low"]["single"] = json!("A0");
            },
        );
        let registry = fixture.root.join("mcp.json");
        let mut config: Value = serde_json::from_slice(&fs::read(&registry).unwrap()).unwrap();
        let principals = config["principals"].as_array_mut().unwrap();
        let uid = rustix::process::geteuid().as_raw();
        for (index, path) in cases.paths.iter().enumerate() {
            principals.push(json!({
                "role":"planner", "identity":format!("agent:{path}"), "origin":path,
                "uid":uid, "token_digest":sha256(token(6 + index as u8).as_bytes()),
            }));
        }
        fs::write(registry, config.to_string()).unwrap();

        let mut grant = json!({
            "kind":"grant","spec":"adf/0.1","id":"origin-limited","state":"proposed",
            "action_types":[ACTION],"level":"A2","scope":"true","signers":[OWNER],
            "expires":timestamp(fixture.now + TimeDelta::hours(1)),
        });
        if let Some(mask) = mask {
            grant["origins"] = json!(mask);
        }
        let schema = fact_schema().unwrap();
        open_store(&fixture.root)
            .submit_grant(&schema, &sign(grant), None, fixture.now, &[])
            .unwrap();

        let server = fixture.start().await;
        let mut probe = None;
        let mut ids = BTreeSet::new();
        let mut request_hashes = BTreeSet::new();
        let request = fixture.request(TARGET, &[]);
        for (credential, origin) in (6..).zip(cases.paths.iter().map(Some)).chain([(2, None)]) {
            let mut client = Client::connect(&fixture.socket, credential).await.unwrap();
            let decision = client.success("request_action", request.clone()).await;
            let admitted = mask
                .as_ref()
                .is_none_or(|mask| origin.is_some_and(|o| mask.contains(o)));
            assert_eq!(
                decision["outcome"],
                if admitted { "allow" } else { "advise" }
            );
            assert_eq!(decision["autonomy"], if admitted { "A2" } else { "A0" });
            assert_eq!(
                decision.get("origin").and_then(Value::as_str),
                origin.map(String::as_str)
            );
            assert_eq!(
                client
                    .success("read_decision", json!({"id":decision["id"]}))
                    .await,
                decision,
            );
            assert!(ids.insert(decision["id"].as_str().unwrap().to_owned()));
            request_hashes.insert(decision["request_hash"].as_str().unwrap().to_owned());
            case_count += 1;
            if credential == 6 && mask.as_ref().is_some_and(|mask| mask == &cases.paths[..1]) {
                probe = Some(decision["id"].as_str().unwrap().to_owned());
                for field in ["origin", "requested_by"] {
                    let mut forged = request.clone();
                    forged[field] = json!(if field == "origin" {
                        "person_started"
                    } else {
                        "agent:rule"
                    });
                    let refusal = client.success("request_action", forged).await;
                    assert_eq!(refusal["refusal"], "invalid_request");
                }
                assert!(Client::connect(&fixture.socket, 5).await.is_err());
            }
        }
        assert_eq!(request_hashes.len(), 1);
        drop(server);
        let mut store = open_store(&fixture.root);
        let decisions: Vec<_> = store
            .records()
            .iter()
            .map(Document::value)
            .filter(|record| {
                record["event"] == "decided"
                    && ids.contains(record["document"]["id"].as_str().unwrap())
            })
            .collect();
        assert_eq!(decisions.len(), 5);
        for (record, origin) in decisions
            .iter()
            .zip(cases.paths.iter().map(Some).chain([None]))
        {
            let decision = &record["document"];
            assert_eq!(
                decision.get("origin").and_then(Value::as_str),
                origin.map(String::as_str)
            );
            assert_eq!(record["decision"], document_hash(decision).unwrap());
            assert_eq!(decision["request_hash"], request_hash(decision).unwrap());
            assert!(record["signature"].is_string());
        }
        if let Some(probe) = probe {
            let allowed = decisions
                .iter()
                .find(|record| record["document"]["id"] == probe)
                .unwrap();
            let allow = allowed["decision"].as_str().unwrap().to_owned();
            let now = allowed["recorded"].as_str().unwrap().parse().unwrap();
            let estate = EstateStore::open(fixture.root.join("estate"))
                .unwrap()
                .snapshot_at(now)
                .unwrap()
                .unwrap()
                .1;
            let recheck = |store: &mut AuthorityStore| {
                store.recheck_allow(
                &schema, &allow, ExecutionRecheck {
                    now,
                    runtime: RuntimeSnapshot {
                        pause: Some(false),
                        hourly_count: None,
                        ledger_writable: true,
                        rechecks: &BTreeMap::new(),
                    },
                },
                &Attribution {
                    agent: "agent:dispatcher", model: "none", harness: "fixture",
                    settings_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    tokens: 0, seconds: 0,
                },
                || Ok(Some(&estate)), |_| None,
            ).unwrap()
            };
            assert!(recheck(&mut store));
            store
                .restrict(
                    "pause-origin-grant",
                    json!({"grant":"origin-limited","effect":"pause"}),
                    OWNER,
                    now,
                )
                .unwrap();
            assert!(!recheck(&mut store));
            let refusal = &store.records().last().unwrap().value()["document"];
            assert_eq!(refusal["origin"], "person_started");
            assert_eq!(refusal["outcome"], "advise");
        }
    }
    assert_eq!(case_count, 85);
    println!("L4 local candidate matrix: {case_count}/85");
}
