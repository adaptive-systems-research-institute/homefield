use std::{collections::BTreeMap, fmt::Write};

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Map, json};
use sha2::Sha256;

use crate::{
    estate::snapshot::Snapshot,
    formats::{Value, duration},
};

pub(super) struct Projector(Hmac<Sha256>);

impl Projector {
    pub(super) fn new(key: &[u8]) -> Self {
        Self(Hmac::new_from_slice(key).expect("HMAC accepts any key length"))
    }

    fn reference(&self, domain: &str, bytes: &[u8]) -> String {
        let mut mac = self.0.clone();
        mac.update(domain.as_bytes());
        mac.update(b"\0");
        mac.update(bytes);
        let mut reference = format!("{domain}-");
        for byte in mac.finalize().into_bytes() {
            write!(reference, "{byte:02x}").expect("write to String");
        }
        reference
    }

    fn opaque(&self, value: &Value) -> Value {
        if value.is_null() {
            Value::Null
        } else {
            self.reference("detail", value.to_string().as_bytes())
                .into()
        }
    }

    pub(super) fn finding_id(&self, id: &str) -> String {
        self.reference("finding", id.as_bytes())
    }

    fn target(&self, id: &str) -> String {
        self.reference("target", id.as_bytes())
    }

    pub(super) fn map(&self, map: &Snapshot, now: DateTime<Utc>, refs: &mut References) -> Value {
        let targets: BTreeMap<_, _> = map
            .routine_assets(now)
            .filter(|asset| asset.is_fresh() && asset.validation_error().is_none())
            .map(|asset| (asset.id(), self.target(asset.id())))
            .collect();
        refs.map = targets
            .iter()
            .map(|(&id, reference)| (reference.clone(), id.to_owned()))
            .collect();
        let assets: Vec<_> = targets
            .iter()
            .map(|(&id, reference)| {
                let asset = map.asset(id, now).expect("listed asset");
                let dependencies: Vec<_> = map
                    .dependency_ids(id)
                    .filter_map(|id| targets.get(id))
                    .collect();
                json!({
                    "id": reference,
                    "type": asset.attribute("type"),
                    "criticality": asset.criticality(),
                    "depends_on": dependencies,
                })
            })
            .collect();
        json!({"assets": assets})
    }

    pub(super) fn finding(&self, finding: &Value, refs: &mut References) -> Value {
        let id = finding["id"].as_str().expect("finding ID");
        let reference = self.finding_id(id);
        refs.findings.insert(reference.clone(), id.to_owned());
        let subject = finding["subject"].as_str().expect("finding subject");
        let reference_to_subject = self.target(subject);
        // Property subjects are reportable but cannot be used as action targets.
        if !subject.starts_with("property:") {
            refs.subjects
                .insert(reference_to_subject.clone(), subject.to_owned());
        }
        let projected = json!({
            "id": reference,
            "class": finding["class"],
            "subject": reference_to_subject,
            "assets": finding["assets"].as_array().expect("finding assets")
                .iter().filter_map(Value::as_str).map(|id| self.target(id)).collect::<Vec<_>>(),
            "property": self.opaque(&finding["property"]),
            "produced_by": self.opaque(&finding["produced_by"]),
            "sources": self.references(&finding["sources"]),
            "observed": finding["observed"],
            "evidence_ref": self.opaque(&finding["evidence_ref"]),
        });
        #[cfg(feature = "l5")]
        let projected = {
            let mut projected = projected;
            if let Some(confidence) = finding.get("confidence") {
                projected["confidence"] = confidence.clone();
            }
            projected
        };
        projected
    }

    /// Preserve every A.4 field. Values taken from a request or containing
    /// policy text cross this boundary only as numbers or opaque references.
    pub(super) fn decision(&self, value: &Value, action: Option<&Value>) -> Value {
        let computed = &value["computed"];
        let computed = if computed.is_null() {
            Value::Null
        } else {
            json!({
                "target": self.target_value(&computed["target"]),
                "strength": computed["strength"],
                "reach": computed["reach"],
                "reversibility": computed["reversibility"],
                "disruption": computed["disruption"],
                "destroys_value": computed["destroys_value"],
                "band": computed["band"],
            })
        };
        let approval = &value["approval"];
        let approval = if approval.is_null() {
            Value::Null
        } else {
            json!({
                "approvers": self.references(&approval["approvers"]),
                "needed": approval["needed"],
                "deadline": approval["deadline"],
                "expires": approval["expires"],
            })
        };
        let arguments = value["arguments"].as_object().map_or_else(
            || self.opaque(&value["arguments"]),
            |arguments| {
                Value::Object(
                    arguments
                        .iter()
                        .map(|(name, value)| {
                            let declared =
                                action.and_then(|definition| definition["arguments"].get(name));
                            let safe_name = if declared.is_some() {
                                name.clone()
                            } else {
                                self.reference("argument", name.as_bytes())
                            };
                            let safe_value = match (declared.and_then(Value::as_str), value) {
                                (Some("asset" | "address"), Value::String(_)) => {
                                    self.target_value(value)
                                }
                                (Some("count"), Value::Number(_)) => value.clone(),
                                (Some("duration"), Value::String(text)) if duration(text) => {
                                    value.clone()
                                }
                                _ => self.opaque(value),
                            };
                            (safe_name, safe_value)
                        })
                        .collect(),
                )
            },
        );
        let decision = json!({
            "kind": value["kind"],
            "spec": value["spec"],
            "id": value["id"],
            "request_hash": value["request_hash"],
            "action_type": action.map_or_else(|| self.opaque(&value["action_type"]), |action| action["id"].clone()),
            "target": self.target_value(&value["target"]),
            "arguments": arguments,
            "findings": value["findings"].as_array().map(|values| {
                values.iter().filter_map(Value::as_str).map(|id| self.finding_id(id)).collect::<Vec<_>>()
            }),
            "requested_by": self.opaque(&value["requested_by"]),
            "decided": value["decided"],
            "shadow": value["shadow"],
            "computed": computed,
            "raised_by": self.rules(&value["raised_by"], &["level", "default"]),
            "lowered_by": self.rules(&value["lowered_by"], &["highest", "pause_switch", "forbids"]),
            "errors": self.rules(&value["errors"], &["error", "input"]),
            "outcome": value["outcome"],
            "autonomy": value["autonomy"],
            "refusal": value["refusal"],
            "lease": value["lease"],
            "approval": approval,
            "approvals": value["approvals"],
            "valid_until": value["valid_until"],
            "policy_digest": value["policy_digest"],
            "compiled_digest": value["compiled_digest"],
            "reasons": self.references(&value["reasons"]),
        });
        #[cfg(feature = "l4")]
        let decision = {
            let mut decision = decision;
            crate::later::l4::project(value, &mut decision);
            decision
        };
        decision
    }

    fn rules(&self, rules: &Value, fixed_fields: &[&str]) -> Vec<Value> {
        rules
            .as_array()
            .expect("decision rules")
            .iter()
            .map(|rule| {
                Value::Object(
                    rule.as_object()
                        .expect("decision rule")
                        .iter()
                        .map(|(key, value)| {
                            let value = if fixed_fields.contains(&key.as_str()) {
                                value.clone()
                            } else {
                                self.opaque(value)
                            };
                            (key.clone(), value)
                        })
                        .collect(),
                )
            })
            .collect()
    }

    fn references(&self, values: &Value) -> Vec<Value> {
        values
            .as_array()
            .expect("reference list")
            .iter()
            .map(|value| self.opaque(value))
            .collect()
    }

    fn target_value(&self, target: &Value) -> Value {
        target
            .as_str()
            .map_or_else(|| self.opaque(target), |target| self.target(target).into())
    }
}

#[derive(Default)]
pub(super) struct References {
    map: BTreeMap<String, String>,
    subjects: BTreeMap<String, String>,
    findings: BTreeMap<String, String>,
}

impl References {
    pub(super) fn clear_findings(&mut self) {
        self.subjects.clear();
        self.findings.clear();
    }

    #[cfg(feature = "l8")]
    pub(super) fn resolve_finding(&self, reference: &str) -> Option<&str> {
        self.findings.get(reference).map(String::as_str)
    }

    pub(super) fn resolve_request(&self, arguments: &mut Map<String, Value>) {
        if let Some(target) = arguments.get_mut("target") {
            self.resolve_target(target);
        }
        if let Some(values) = arguments
            .get_mut("arguments")
            .and_then(Value::as_object_mut)
        {
            for value in values.values_mut() {
                self.resolve_target(value);
            }
        }
        if let Some(citations) = arguments.get_mut("findings").and_then(Value::as_array_mut) {
            for value in citations {
                if let Some(id) = value
                    .as_str()
                    .and_then(|reference| self.findings.get(reference))
                {
                    *value = id.clone().into();
                }
            }
        }
    }

    fn resolve_target(&self, target: &mut Value) {
        if let Some(id) = target.as_str().and_then(|reference| {
            self.map
                .get(reference)
                .or_else(|| self.subjects.get(reference))
        }) {
            *target = id.clone().into();
        }
    }
}
