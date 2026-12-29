use homefield::knowledge::ThreatGraph;
use serde_json::{Value, json};

fn pattern(id: &str, status: &str, references: &[(&str, &str)]) -> Value {
    let mut all = vec![json!({"source_name": "capec", "external_id": id})];
    all.extend(
        references
            .iter()
            .map(|(source, id)| json!({"source_name": source, "external_id": id})),
    );
    json!({"type": "attack-pattern", "name": id, "x_capec_status": status, "external_references": all})
}

fn attack(kind: &str, stix: &str, id: &str, revoked: bool) -> Value {
    json!({"type": kind, "id": stix, "name": id, "revoked": revoked,
        "external_references": [{"source_name": "mitre-attack", "external_id": id}]})
}

fn mitigates(from: &str, to: &str, deprecated: bool) -> Value {
    json!({"type": "relationship", "relationship_type": "mitigates",
        "source_ref": from, "target_ref": to, "x_mitre_deprecated": deprecated})
}

fn exploited(id: &str, product: &str, added: &str, weaknesses: &[&str]) -> Value {
    json!({"cveID": id, "vulnerabilityName": id, "vendorProject": "Linux", "product": product,
        "dateAdded": added, "knownRansomwareCampaignUse": "Unknown", "cwes": weaknesses,
        "notes": "https://git.example/fix ; Directive: https://example.com/directive"})
}

fn build() -> ThreatGraph {
    let kev = json!({"vulnerabilities": [
        exploited("CVE-2026-0001", "Kernel", "2026-01-01", &["CWE-1"]),
        exploited("CVE-2026-0002", "Kernel", "2026-02-01", &["CWE-9"]),
        exploited("CVE-2026-0003", "Other", "2026-03-01", &[]),
    ]});
    let capec = json!({"objects": [
        pattern("CAPEC-1", "Stable", &[("cwe", "CWE-1"), ("ATTACK", "1001"), ("ATTACK", "T1002"), ("ATTACK", "1999")]),
        pattern("CAPEC-2", "Deprecated", &[("cwe", "CWE-1")]),
    ]});
    let attack = json!({"objects": [
        attack("attack-pattern", "t1", "T1001", false),
        attack("attack-pattern", "t2", "T1002", true),
        attack("course-of-action", "m1", "M1001", false),
        attack("course-of-action", "m2", "M1002", false),
        mitigates("m1", "t1", false),
        mitigates("m2", "t1", true),
    ]});
    let bytes = |value: Value| serde_json::to_vec(&value).unwrap();
    ThreatGraph::build(&bytes(kev), &bytes(capec), &bytes(attack)).unwrap()
}

#[test]
fn follows_an_exploited_vulnerability_to_its_mitigations() {
    let mut found = build().explain("CVE-2026-0001").unwrap();
    assert_eq!(
        found["exploited"]["references"],
        json!(["https://git.example/fix", "https://example.com/directive"])
    );
    let leads = found["leads"].take();
    assert_eq!(
        leads,
        json!({
            "weaknesses": [{"id": "CWE-1", "name": null, "via": ["CVE-2026-0001"]}],
            "attack_patterns": [{"id": "CAPEC-1", "name": "CAPEC-1", "via": ["CWE-1"]}],
            "techniques": [{"id": "T1001", "name": "T1001", "via": ["CAPEC-1"]}],
            "mitigations": [{"id": "M1001", "name": "M1001", "via": ["T1001"]}],
        })
    );
}

#[test]
fn stops_where_the_catalogs_have_no_link() {
    let graph = build();
    let leads = graph.explain("CVE-2026-0002").unwrap()["leads"].take();
    assert_eq!(leads["weaknesses"][0]["id"], "CWE-9");
    assert_eq!(leads["attack_patterns"], json!([]));
    assert_eq!(leads["mitigations"], json!([]));
    assert!(graph.explain("CVE-1999-0001").is_err());
    assert!(graph.explain("CWE-1").is_err());
}

#[test]
fn lists_a_product_newest_first() {
    let found = build().exploited("linux kernel");
    let ids: Vec<_> = found.iter().map(|entry| &entry["id"]).collect();
    assert_eq!(ids, ["CVE-2026-0002", "CVE-2026-0001"]);
}

#[test]
fn refuses_a_catalog_with_nothing_in_it() {
    let empty = br#"{"objects": []}"#;
    let kev = br#"{"vulnerabilities": []}"#;
    assert!(ThreatGraph::build(kev, empty, empty).is_err());
    assert!(ThreatGraph::build(b"<html>", empty, empty).is_err());
}
