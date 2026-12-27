use super::*;

#[derive(serde::Deserialize)]
struct Case {
    id: String,
    citations: Vec<String>,
    #[serde(default)]
    permute: bool,
    #[serde(default)]
    remove_class: Option<String>,
    strength: String,
    grant_applies: bool,
}

#[test]
fn proposed_l12_citation_vectors() {
    let base = cases();
    let base = case(&base, "ban-unregistered-address");
    let published =
        fs::read_to_string(Path::new(CONFORMANCE).join("core/ban-unregistered-address.yaml"))
            .unwrap();
    let base_value = homefield::formats::decode_signing_draft(&published).unwrap();
    let grant = homefield::formats::decode_signing_draft(include_str!(
        "../vectors/later/l12/spec-grant.yaml"
    ))
    .unwrap();
    let rows: Vec<Value> =
        serde_json::from_str(include_str!("../vectors/later/l12/cases.json")).unwrap();

    let mut runs = 0;
    for row in rows {
        let scenario: Case = serde_json::from_value(row.clone()).unwrap();
        let mut base_value = base_value.clone();
        let mut grant = grant.clone();
        if let Some(classes) = row.get("classes") {
            if classes.is_null() {
                grant.as_object_mut().unwrap().remove("finding_classes");
            } else {
                grant["finding_classes"] = classes.clone();
            }
        }
        let mut other_class = base_value["finding_classes"][0].clone();
        other_class["id"] = json!("auth.other");
        base_value["finding_classes"]
            .as_array_mut()
            .unwrap()
            .push(other_class);
        if let Some(removed) = &scenario.remove_class {
            base_value["finding_classes"]
                .as_array_mut()
                .unwrap()
                .retain(|class| class["id"] != *removed);
        }
        for (id, class, off_target) in [
            ("f-unlisted", "auth.other", false),
            ("f-off-target", "auth.other", true),
            ("f-off-target-matching", "auth.bruteforce", true),
        ] {
            let mut finding = base_value["findings"][0].clone();
            finding["id"] = json!(id);
            finding["class"] = json!(class);
            if off_target {
                finding["subject"] = json!("ip_address:203.0.113.41");
            }
            base_value["findings"].as_array_mut().unwrap().push(finding);
        }
        base_value["grants"] = json!([grant]);

        let mut citations = scenario.citations;
        citations.sort();
        loop {
            base_value["request"]["findings"] = json!(citations);
            let input = serde_json::from_value(base_value.clone()).unwrap();
            let actual = replay_vector(&input, id(runs));
            assert_eq!(
                actual["computed"]["strength"], scenario.strength,
                "{}",
                scenario.id
            );
            let mut expected = if scenario.strength == "mechanical" {
                let mut core = base_value["expected"].clone();
                if scenario.grant_applies {
                    core["raised_by"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"grant": "block-ssh-bruteforce", "level": "A3"}));
                }
                core
            } else {
                let mut raised_by = vec![json!({"default": "low.single", "level": "A2"})];
                if scenario.grant_applies {
                    raised_by.push(json!({"grant": "block-ssh-bruteforce", "level": "A3"}));
                }
                json!({"outcome": "allow", "autonomy": if scenario.grant_applies {"A3"} else {"A2"},
                    "raised_by": raised_by, "lease": "10m", "errors": []})
            };
            expected["refusal"] = Value::Null;
            vectors::compare::decision(expected.as_object().unwrap(), &actual)
                .unwrap_or_else(|err| panic!("{}: {citations:?}: {err}", scenario.id));
            decisions::assert_decision(&actual);
            if !scenario.grant_applies && scenario.strength == "mechanical" {
                base.compare(&actual).unwrap();
            }
            runs += 1;
            if !scenario.permute || !next_permutation(&mut citations) {
                break;
            }
        }
    }
    assert_eq!(runs, 18);
    println!("{runs} proposed L12 citation vector permutations passed");
}

fn next_permutation(values: &mut [String]) -> bool {
    let Some(pivot) = values.windows(2).rposition(|pair| pair[0] < pair[1]) else {
        return false;
    };
    let tail = &mut values[pivot..];
    let successor = tail.iter().rposition(|value| *value > tail[0]).unwrap();
    tail.swap(0, successor);
    tail[1..].reverse();
    true
}

#[test]
fn approval_pass_checks_the_citations_again() {
    let published =
        fs::read_to_string(Path::new(CONFORMANCE).join("core/approved-request-allowed.yaml"))
            .unwrap();
    let mut vector = homefield::formats::decode_signing_draft(&published).unwrap();
    vector["grants"] = json!([{
        "kind": "grant", "spec": "adf/0.1", "id": "isolate-intrusion",
        "state": "active", "signers": ["person:owner"], "signatures": [],
        "expires": "2027-06-30T00:00:00Z", "scope": "true",
        "action_types": ["isolate_host"], "level": "A1",
        "minimum_strength": "single", "finding_classes": ["host.intrusion"]
    }]);
    let inputs = serde_json::from_value(vector.clone()).unwrap();
    let readable = replay_vector(&inputs, id(0));
    assert_eq!(readable["outcome"], "allow");
    assert!(
        readable["raised_by"]
            .as_array()
            .unwrap()
            .contains(&json!({"grant": "isolate-intrusion", "level": "A1"}))
    );
    vector["findings"] = json!("unreadable");
    let inputs = serde_json::from_value(vector).unwrap();
    let unreadable = replay_vector(&inputs, id(1));
    assert_eq!(readable["request_hash"], unreadable["request_hash"]);
    assert_eq!(readable["approvals"], unreadable["approvals"]);
    assert_eq!(unreadable["outcome"], "allow");
    assert_eq!(
        unreadable["raised_by"],
        json!([{"default": "moderate.single", "level": "A1"}])
    );
}
