use super::*;

const EXPOSURE: &str = "credential.public";
const REAPPEARANCE: &str = "foothold.observed";
const SCAN: &str = "check:public-credential-scan";
const STORE: &str = "check:store-observation";
const SCAN_SOURCE: &str = "source:fixture-scan";
const STORE_SOURCE: &str = "source:fixture-store";
const REPO_SOURCE: &str = "source:fixture-repo";
const PASTE_SOURCE: &str = "source:fixture-paste";
pub(super) const DEPENDENT: &str = "service:fixture-dependent";

#[derive(Clone, Copy)]
pub(super) enum Evidence {
    Mechanical,
    Corroborated,
    Single,
}

pub(super) struct Facts<'a> {
    service: Option<&'a service::Service>,
    critical: bool,
    findings: Vec<Document>,
    checks: BTreeMap<String, Recheck>,
    no_check: BTreeMap<String, Recheck>,
    last_observation: Value,
}

impl<'a> Facts<'a> {
    pub(super) fn exposure(
        service: Option<&'a service::Service>,
        critical: bool,
        evidence: Evidence,
    ) -> Self {
        let mut facts = Self {
            service,
            critical,
            findings: Vec::new(),
            checks: BTreeMap::new(),
            no_check: BTreeMap::new(),
            last_observation: Value::Null,
        };
        match evidence {
            Evidence::Mechanical => {
                facts.add(
                    "exposure",
                    EXPOSURE,
                    SCAN,
                    SCAN_SOURCE,
                    &json!({"exposed":true}),
                );
            }
            Evidence::Corroborated | Evidence::Single => {
                facts.add(
                    "repo",
                    EXPOSURE,
                    "agent:repo-reader",
                    REPO_SOURCE,
                    &json!({"exposed":true}),
                );
                if matches!(evidence, Evidence::Corroborated) {
                    facts.add(
                        "paste",
                        EXPOSURE,
                        "agent:paste-reader",
                        PASTE_SOURCE,
                        &json!({"exposed":true}),
                    );
                }
            }
        }
        facts
    }

    pub(super) fn observe_foothold(&mut self, id: &str) {
        let observed = self.service.unwrap().store().unwrap();
        assert!(observed["marker"] == true || observed["foothold"] == true);
        self.findings.clear();
        self.checks.clear();
        self.add(id, REAPPEARANCE, STORE, STORE_SOURCE, &observed);
    }

    fn add(&mut self, id: &str, class: &str, producer: &str, source: &str, observation: &Value) {
        let at = clock();
        self.last_observation =
            json!({"observed":at, "id":id, "source":source, "observation":observation});
        self.findings.push(parsed(&json!({
            "kind":"finding", "spec":"adf/0.1", "id":id, "class":class, "subject":IDENTITY,
            "assets":[], "property":null, "produced_by":producer, "sources":[source],
            "observed":at, "evidence_ref":sha256(self.last_observation.to_string().as_bytes()),
        })));
        if matches!(producer, SCAN | STORE) {
            self.checks.insert(id.into(), Recheck::Holds);
        }
    }

    pub(super) fn findings(&self) -> &[Document] {
        &self.findings
    }

    pub(super) fn last_observation(&self) -> &Value {
        &self.last_observation
    }

    pub(super) fn request(&self, action: &str, now: DateTime<Utc>) -> Document {
        parsed(&json!({
            "kind":"action_request", "spec":"adf/0.1", "action_type":action, "target":IDENTITY,
            "arguments":{}, "findings":self.findings.iter().map(|doc| &doc.value()["id"]).collect::<Vec<_>>(),
            "requested":now, "requested_by":"agent:respond-range",
        }))
    }

    fn snapshot_with_facts(
        &self,
        now: DateTime<Utc>,
        observed: bool,
    ) -> Result<Snapshot, FormatError> {
        let asset = |id: &str, kind, criticality, parents, facts: Vec<Value>| {
            parsed(&json!({
                "kind":"asset", "spec":"adf/0.1", "id":id, "type":kind, "owner":OWNER,
                "criticality":criticality, "depends_on":parents, "dependents":[],
                "reachable_by":[], "tags":[], "shared_writable":false, "source":SCAN_SOURCE,
                "confirmed":now, "fresh_for":"1h", "facts":facts,
            }))
        };
        let mut facts = Vec::new();
        if observed && let Some(service) = self.service {
            let credential = service.credential_access();
            let session = service.session_access();
            let store = service.store();
            if let (Ok(credential), Ok(session), Ok(store)) = (credential, session, store)
                && let (Some(foothold), Some(marker)) =
                    (store["foothold"].as_bool(), store["marker"].as_bool())
            {
                for (name, value) in [
                    ("credential_denied", !credential),
                    ("session_denied", !session),
                    ("credential_evicted", !credential && !session),
                    ("store_clear", !foothold && !marker),
                    (
                        "eviction_clear",
                        !credential && !session && !foothold && !marker,
                    ),
                ] {
                    facts.push(json!({
                        "name":name, "value":value, "source":STORE_SOURCE,
                        "confirmed":now, "fresh_for":"1m",
                    }));
                }
            }
        }
        let mut assets = vec![asset(IDENTITY, "identity", 1, json!([]), facts)];
        assets.extend(
            [SCAN_SOURCE, STORE_SOURCE, REPO_SOURCE, PASTE_SOURCE]
                .map(|id| asset(id, "source", 1, json!([]), Vec::new())),
        );
        if self.critical {
            assets.push(asset(
                DEPENDENT,
                "service",
                3,
                json!([IDENTITY]),
                Vec::new(),
            ));
        }
        Snapshot::new(assets)
    }
}

impl ExecutionFacts for Facts<'_> {
    fn runtime(&self, _: DateTime<Utc>) -> RuntimeSnapshot<'_> {
        let rechecks = match self.findings.first().map(|doc| &doc.value()["class"]) {
            Some(class)
                if class == EXPOSURE
                    && self.service.is_some_and(|service| {
                        service.store().is_ok_and(|s| s["exposed"] == true)
                    }) =>
            {
                &self.checks
            }
            Some(class)
                if class == REAPPEARANCE
                    && self.service.is_some_and(|service| {
                        service
                            .store()
                            .is_ok_and(|s| s["marker"] == true || s["foothold"] == true)
                    }) =>
            {
                &self.checks
            }
            _ => &self.no_check,
        };
        RuntimeSnapshot {
            pause: Some(false),
            hourly_count: None,
            ledger_writable: true,
            rechecks,
        }
    }

    fn snapshot(&self, now: DateTime<Utc>) -> Result<Option<Snapshot>, FormatError> {
        self.snapshot_with_facts(now, false).map(Some)
    }

    fn effect_snapshot(
        &self,
        _: &str,
        _: &Value,
        now: DateTime<Utc>,
    ) -> Result<Option<Snapshot>, FormatError> {
        self.snapshot_with_facts(now, true).map(Some)
    }

    fn finding(&self, id: &str) -> Option<(&Document, &str)> {
        self.findings
            .iter()
            .find(|doc| doc.value()["id"] == id)
            .map(|doc| (doc, doc.value()["produced_by"].as_str().unwrap()))
    }
}

pub(super) fn schema() -> FactSchema {
    FactSchema::new(
        [
            "management_internet_reachable",
            "credential_denied",
            "session_denied",
            "store_clear",
            "eviction_clear",
            "credential_evicted",
        ]
        .map(|name| (name, FactType::Bool)),
    )
    .unwrap()
}

fn action(
    id: &str,
    verb: &str,
    function: &str,
    verification: Option<&str>,
    rate_limit: Option<u32>,
) -> Value {
    json!({
        "kind":"action_type", "spec":"adf/0.1", "id":id, "verb":verb, "target":"identity",
        "arguments":{}, "function":function, "technique":null, "preconditions":[],
        "effect": match id {
            REVOKE => "The exposed fixture credential can no longer authenticate.",
            CONTAIN => "The issued fixture session can no longer access the store.",
            EVICT => "The fixture foothold and coordination marker are removed.",
            CHECK => "Observe access and the store independently after eviction.",
            _ => "Stage a notice in the local fixture inbox.",
        },
        "changes_state":rate_limit.is_some(),
        "reversibility":{
            "restore":"none", "persistence":"until_undone", "undo":null,
            "undo_effort":"procedure", "undo_window":"none", "tested_on":[],
        },
        "preparation":[], "disruption":"one", "destroys_value":false, "no_value_for":[],
        "loss_while_in_force":"", "residue":[], "reach":"target", "reach_count":null,
        "verification":verification, "unverifiable":verification.is_none().then_some("External delivery is never attempted in the fixture."),
        "lease":"none", "rate_limit":rate_limit, "fallback":null, "on_adf_failure":"hold",
        "replaces":null, "signatures":[],
    })
}

pub(super) fn catalog(limit: u32) -> Vec<Value> {
    let finding = |id, producers| {
        json!({
            "kind":"finding_class", "spec":"adf/0.1", "id":id, "subject":["identity"],
            "producers":producers, "replaces":null, "signatures":[],
        })
    };
    let mut revoke = action(
        REVOKE,
        "deny",
        "evict",
        Some("resource.credential_evicted"),
        Some(10),
    );
    revoke["reach"] = json!("dependents");
    revoke["technique"] = json!("Credential Revocation");
    revoke["destroys_value"] = json!(true);
    revoke["no_value_for"] = json!([EXPOSURE]);
    let mut notice = action(NOTICE, "notify", "evict", None, Some(2));
    notice["residue"] = json!(["outside_notice"]);
    let mut check = action(CHECK, "query", "detect", Some(CLEAR), None);
    check["disruption"] = json!("none");
    vec![
        finding(
            EXPOSURE,
            json!([
                {"id":SCAN,"deterministic":true}, {"id":"agent:repo-reader","deterministic":false},
                {"id":"agent:paste-reader","deterministic":false},
            ]),
        ),
        finding(REAPPEARANCE, json!([{"id":STORE,"deterministic":true}])),
        revoke,
        action(
            CONTAIN,
            "deny",
            "isolate",
            Some("resource.session_denied"),
            Some(4),
        ),
        action(
            EVICT,
            "delete",
            "evict",
            Some("resource.store_clear"),
            Some(limit),
        ),
        check,
        notice,
    ]
}
