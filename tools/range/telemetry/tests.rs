use serde_json::{Value, json};

use super::*;

fn put(root: &Path, file: &str, data: &Value) {
    std::fs::write(root.join(file), serde_json::to_vec(data).unwrap()).unwrap();
}

fn capture() -> Value {
    serde_json::from_str(include_str!("fixtures/capture.json")).unwrap()
}

fn row(attempt: &Value) -> Value {
    let success = attempt["terminal"] == "success";
    json!({
        "requestId": attempt["plexus_id"],
        "sessionId": "range-test",
        "incomingModelAlias": "range-alias",
        "provider": "range-provider",
        "upstreamModel": "range-model",
        "responseStatus": attempt["terminal"],
        "startTime": attempt["started_ms"].as_i64().unwrap() + 6000,
        "durationMs": 200,
        "tokensInput": success.then_some(4),
        "tokensOutput": success.then_some(0),
        "costTotal": success.then_some(0),
        "isStreamed": attempt["streamed"],
        "attemptCount": 1,
        "hasDebug": true
    })
}

fn pages(root: &Path, rows: &[Value]) {
    for (number, data) in rows.chunks(2).enumerate() {
        let offset = number * 2;
        put(
            root,
            &format!("usage-{offset}.json"),
            &json!({
                "data": data, "limit": 2, "offset": offset, "total": rows.len()
            }),
        );
    }
}

fn evaluate(root: &Path, capture: &Value, records: &[Document]) -> Result<Value> {
    let capture = serde_json::from_value(capture.clone()).unwrap();
    reconcile(root, &capture, records, 14001).map(|report| serde_json::to_value(report).unwrap())
}

#[test]
fn replay_signed_shadow_with_pinned_pages() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let records = crate::ledger::tests::telemetry_fixture();
    let mut capture = capture();
    for (call, record) in capture["calls"].as_array_mut().unwrap()[1..]
        .iter_mut()
        .zip(&records)
    {
        call["decision"] = record.value()["document"]["id"].clone();
        call["request_hash"] = record.value()["document"]["request_hash"].clone();
    }
    assert_eq!(
        capture["calls"][2]["request_hash"],
        capture["calls"][3]["request_hash"]
    );
    assert_ne!(
        capture["calls"][2]["decision"],
        capture["calls"][3]["decision"]
    );
    let canary = ["dynamic", "observer", "secret"].join("-");
    let attempts = capture["attempts"].as_array().unwrap();
    let mut rows: Vec<_> = attempts.iter().map(row).collect();
    for attempt in attempts {
        let id = attempt["plexus_id"].as_str().unwrap();
        put(
            root,
            &format!("debug-{id}.json"),
            &json!({
                "requestId": id,
                "rawRequest": {"content": canary},
                "transformedRequest": {"content": canary},
                "rawResponse": {"content": canary},
                "transformedResponse": {"content": canary},
                "rawResponseSnapshot": {"partial": canary},
                "transformedResponseSnapshot": {"partial": canary},
            }),
        );
    }
    pages(root, &rows);
    let report = evaluate(root, &capture, &records).unwrap();
    let expected: Value = serde_json::from_str(include_str!("fixtures/report.json")).unwrap();
    assert_eq!(report, expected);
    assert!(!report.to_string().contains(&canary));
    assert!(!report.to_string().contains("range-model"));
    assert!(!report.to_string().contains("range-test"));

    let mut altered = capture.clone();
    altered["calls"][4]["outcome"] = json!("response");
    assert_eq!(evaluate(root, &altered, &records), Err(Failure::LedgerJoin));
    altered["calls"][4]["outcome"] = json!("error");
    altered["calls"][3]["outcome"] = json!("error");
    altered["calls"][3]["decision"] = Value::Null;
    altered["calls"][3]["request_hash"] = Value::Null;
    assert_eq!(evaluate(root, &altered, &records), Err(Failure::LedgerJoin));

    rows.reverse();
    pages(root, &rows);
    for field in ["turns", "attempts", "calls"] {
        capture[field].as_array_mut().unwrap().reverse();
    }
    assert_eq!(evaluate(root, &capture, &records).unwrap(), report);

    let mut altered = capture.clone();
    let attempt = altered["attempts"][0].clone();
    altered["attempts"].as_array_mut().unwrap().push(attempt);
    assert_eq!(evaluate(root, &altered, &records), Err(Failure::Duplicate));
    let mut altered = capture.clone();
    altered["calls"][0]["run"] = json!("different-run");
    assert_eq!(evaluate(root, &altered, &records), Err(Failure::CrossRun));
    let mut altered = capture.clone();
    altered["attempts"][0]["revision"] = json!("another-revision");
    assert_eq!(evaluate(root, &altered, &records), Err(Failure::Revision));
    let mut altered = capture.clone();
    altered["attempts"][0]["plexus_id"] = altered["attempts"][1]["plexus_id"].clone();
    assert_eq!(evaluate(root, &altered, &records), Err(Failure::Duplicate));
    let mut altered = capture.clone();
    altered["route"]["gateway_offset_ms"] = json!(0);
    assert_eq!(evaluate(root, &altered, &records), Err(Failure::Timing));
    assert_eq!(
        evaluate(root, &capture, &records[..2]),
        Err(Failure::LedgerJoin)
    );

    let mut duplicated = rows.clone();
    duplicated[1] = duplicated[0].clone();
    pages(root, &duplicated);
    assert_eq!(evaluate(root, &capture, &records), Err(Failure::Duplicate));

    let mut retry = rows.clone();
    retry[0]["attemptCount"] = json!(2);
    pages(root, &retry);
    assert_eq!(
        evaluate(root, &capture, &records),
        Err(Failure::GatewayRetryCapture)
    );

    pages(root, &rows);
    let id = rows[0]["requestId"].as_str().unwrap();
    put(
        root,
        &format!("debug-{id}.json"),
        &json!({
            "requestId": id,
            "rawRequest": {},
            "transformedRequest": {},
            "rawResponseSnapshot": {}
        }),
    );
    assert_eq!(
        evaluate(root, &capture, &records),
        Err(Failure::BoundaryCapture)
    );
}

#[test]
fn direct_harness_disambiguates_zero_and_absent_usage_without_gateway() {
    let root = tempfile::tempdir().unwrap();
    let mut capture = capture();
    capture["route"] = json!({"kind":"direct","revision":"range-revision"});
    capture["turn_counts"] = json!({"reader":1,"planner":0});
    capture["turns"] = json!([capture["turns"][0]]);
    capture["calls"] = json!([]);
    capture["attempts"] = json!([capture["attempts"][0]]);
    let attempt = &mut capture["attempts"][0];
    attempt["calls"] = json!(0);
    attempt["plexus_id"] = Value::Null;
    attempt["direct"] =
        json!({"request_ref":"request-private","terminal_ref":"terminal-private","tokens_input":0});
    let report = evaluate(root.path(), &capture, &[]).unwrap();
    assert_eq!(report["inference"][0]["tokens_input"], 0);
    assert!(report["inference"][0]["tokens_output"].is_null());
    assert!(report["inference"][0]["reported_cost"].is_null());
    assert_eq!(report["counts"]["tool_free_turns"], 1);
    assert_eq!(report["live_certified"], false);

    let mut gap = capture.clone();
    gap["turns"][0]["turn"] = json!(1);
    gap["attempts"][0]["key"]["turn"] = json!(1);
    assert_eq!(
        evaluate(root.path(), &gap, &[]),
        Err(Failure::IncompleteHarness)
    );
    let mut truncated = capture.clone();
    truncated["turn_counts"]["reader"] = json!(2);
    assert_eq!(
        evaluate(root.path(), &truncated, &[]),
        Err(Failure::IncompleteHarness)
    );

    let mut duplicated = capture.clone();
    duplicated["turns"][0]["attempts"] = json!(2);
    let mut second = duplicated["attempts"][0].clone();
    second["key"]["attempt"] = json!(1);
    second["started_ms"] = json!(10500);
    second["ended_ms"] = json!(10700);
    duplicated["attempts"].as_array_mut().unwrap().push(second);
    assert_eq!(
        evaluate(root.path(), &duplicated, &[]),
        Err(Failure::Duplicate)
    );

    capture["source"] = json!("observer");
    capture["expires_ms"] = json!(14000);
    assert_eq!(
        evaluate(root.path(), &capture, &[]),
        Err(Failure::Retention)
    );
}
