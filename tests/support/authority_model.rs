use super::{Inputs, Value, assert_decision, check_refusal, id, inputs, json};
use crate::{decisions::replay_vector, vector_inputs::Read};

const PROTECTED_DOMAIN_CONTROLLER: &str = r#"resource.tags.contains("domain-controller")"#;

fn protected_domain_controller() -> Inputs {
    let mut input = inputs("isolate-workstation-corroborated");
    let Read::Readable(estate) = &mut input.estate else {
        unreachable!()
    };
    estate[0]["tags"] = json!(["domain-controller"]);
    let Read::Readable(defaults) = &mut input.defaults else {
        unreachable!()
    };
    defaults.insert("protected".into(), json!([PROTECTED_DOMAIN_CONTROLLER]));
    input
}

fn mechanical_rebuild(name: &str) -> Inputs {
    let mut rebuild = inputs(name);
    let mechanical = inputs("isolate-workstation-mechanical");
    let Read::Readable(classes) = &mut rebuild.finding_classes else {
        unreachable!()
    };
    let Read::Readable(source_classes) = mechanical.finding_classes else {
        unreachable!()
    };
    classes.extend(
        source_classes
            .into_iter()
            .filter(|class| class["id"] == "malware.known_hash"),
    );
    let Read::Readable(mut findings) = mechanical.findings else {
        unreachable!()
    };
    findings[0]["subject"] = rebuild.request["target"].clone();
    rebuild.findings = Read::Readable(findings);
    rebuild.request["findings"] = mechanical.request["findings"].clone();
    rebuild.state.rechecks = mechanical.state.rechecks;
    rebuild
}

#[test]
fn twelve_probe_decisions_through_the_gate() {
    // The probe supplies its grades. Here the gate computes them from the
    // request, finding provenance, estate, and action type.
    let cases = [
        (
            "ban-unregistered-address",
            inputs("ban-unregistered-address"),
            "low",
            "mechanical",
            "A3",
        ),
        (
            "block-registered-partner-address",
            inputs("block-registered-partner-address"),
            "moderate",
            "mechanical",
            "A1",
        ),
        (
            "revoke-public-credential",
            inputs("revoke-public-credential"),
            "low",
            "mechanical",
            "A3",
        ),
        (
            "revoke-public-credential-corroborated",
            inputs("revoke-public-credential-corroborated"),
            "moderate",
            "corroborated",
            "A1",
        ),
        (
            "isolate-workstation-corroborated",
            inputs("isolate-workstation-corroborated"),
            "moderate",
            "corroborated",
            "A2",
        ),
        (
            "isolate-workstation-single",
            inputs("isolate-workstation-single"),
            "moderate",
            "single",
            "A1",
        ),
        (
            "protected-domain-controller",
            protected_domain_controller(),
            "moderate",
            "corroborated",
            "A1",
        ),
        (
            "rate-limit-reached",
            inputs("rate-limit-reached"),
            "moderate",
            "corroborated",
            "A1",
        ),
        (
            "rebuild-host-single",
            inputs("rebuild-host-single"),
            "high",
            "single",
            "A0",
        ),
        (
            "rebuild-lab-host-under-high-band-grant",
            mechanical_rebuild("rebuild-lab-host-under-high-band-grant"),
            "high",
            "mechanical",
            "A3",
        ),
        (
            "rebuild-lab-host-grant-without-highest-band",
            mechanical_rebuild("rebuild-lab-host-grant-without-highest-band"),
            "high",
            "mechanical",
            "A1",
        ),
        (
            "rebuild-lab-host-high-band-locked",
            mechanical_rebuild("rebuild-lab-host-high-band-locked"),
            "high",
            "mechanical",
            "A1",
        ),
    ];

    for (index, (name, input, band, strength, level)) in cases.into_iter().enumerate() {
        let decision = replay_vector(&input, id(index));
        assert_decision(&decision);
        assert_eq!(decision["computed"]["band"], band, "{name}");
        assert_eq!(decision["computed"]["strength"], strength, "{name}");
        assert_eq!(decision["autonomy"], level, "{name}");
        let outcome = match level {
            "A0" => "advise",
            "A1" => "require_approval",
            _ => "allow",
        };
        assert_eq!(decision["outcome"], outcome, "{name}");
        assert_eq!(decision["errors"], json!([]), "{name}");
        if name == "protected-domain-controller" {
            assert_eq!(
                decision["lowered_by"],
                json!([
                    {"protected": PROTECTED_DOMAIN_CONTROLLER, "highest": "A1"}
                ])
            );
        }
        println!("probe-{name}\t{band}\t{strength}\t{level}\tpass");
    }
}

#[test]
fn probe_missing_criticality_is_refused_and_diagnosed() {
    let mut input = protected_domain_controller();
    let Read::Readable(estate) = &mut input.estate else {
        unreachable!()
    };
    estate[0].as_object_mut().unwrap().remove("criticality");
    let Read::Readable(defaults) = &mut input.defaults else {
        unreachable!()
    };
    defaults.insert("protected".into(), json!(["resource.criticality == 3"]));
    let decision = replay_vector(&input, id(0));
    check_refusal(&decision, "facts");
    assert!(
        decision["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| {
                reason
                    .as_str()
                    .is_some_and(|reason| reason.contains("criticality"))
            }),
        "{decision}"
    );
    assert_eq!(decision["computed"], Value::Null);
}
