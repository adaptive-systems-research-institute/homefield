use super::*;
use crate::later::l1::{Agreement, Demotion, Observation};

const SIGNER: &[(&str, u8)] = &[(OWNER, 1)];
const OTHER: &str = "read_again";
const SUPPORT: &[&str] = &["earned-first", "earned-second"];

struct Cases {
    fixture: Fixture,
    other_request: Document,
}

impl Cases {
    fn new() -> Self {
        let fixture = Fixture::new();
        let mut request = fixture.request.value().clone();
        request["action_type"] = json!(OTHER);
        Self {
            fixture,
            other_request: document(&request),
        }
    }

    fn seeds(&self) -> [WitnessSeed<'_>; 2] {
        [
            self.fixture.seeds().into_iter().next().unwrap(),
            WitnessSeed {
                id: "second-action-type",
                request: &self.other_request,
                ..self.fixture.seeds().into_iter().next().unwrap()
            },
        ]
    }
}

impl std::ops::Deref for Cases {
    type Target = Fixture;

    fn deref(&self) -> &Fixture {
        &self.fixture
    }
}

fn policy() -> Value {
    decode_signing_draft(include_str!(
        "../../../../tests/vectors/later/l1/promotion.yaml"
    ))
    .unwrap()
}

fn promote_value(action: &str, grants: &[&str], unlock: Option<&Document>) -> Value {
    let mut value = policy();
    value["id"] = json!(format!("promote-{action}"));
    value["action_type"] = json!(action);
    value["supports"]["grants"] = json!(grants);
    value["supports"]["unlocked_version"] = json!(unlock.map(|d| hash(d.value())));
    value["checked_every"] = json!(if action == ACTION { "10s" } else { "1h" });
    value
}

fn action_value(f: &Fixture, store: &AuthorityStore, id: &str) -> Value {
    let mut action = f.vector["catalog"][0].clone();
    action["id"] = json!(id);
    action["lock"] = json!("A1");
    action["replaces"] = json!(store.version(Kind::ActionType, id).map(|d| hash(d.value())));
    action
}

fn locked(f: &Cases) -> AuthorityStore {
    let mut store = f.ready(1);
    for id in [ACTION, OTHER] {
        let action = sign(action_value(f, &store, id), SIGNER);
        store
            .activate_version(&f.schema, &action, at(1), &f.seeds())
            .unwrap();
    }
    store
}

fn successor(store: &AuthorityStore) -> Value {
    let action = store.version(Kind::ActionType, ACTION).unwrap();
    let mut value = action.value().clone();
    value.as_object_mut().unwrap().remove("lock");
    value["replaces"] = json!(hash(action.value()));
    value
}

fn activate(f: &Cases, store: &mut AuthorityStore, value: &Document, second: i64) {
    store
        .activate_version(&f.schema, value, at(second), &f.seeds())
        .unwrap();
}

fn activate_grant(f: &Cases, store: &mut AuthorityStore, id: &str, action: &str) {
    let mut value = grant(id, &[OWNER], 600);
    value["action_types"] = json!([action]);
    let result = store
        .submit_grant(&f.schema, &sign(value, SIGNER), None, at(3), &f.seeds())
        .unwrap();
    assert!(matches!(result, GrantSubmission::Activated(_)));
}

fn observation(second: i64) -> Observation {
    Observation {
        observed_at: at(second),
        agreement: Some(Agreement {
            compared: 20,
            agreed: 19,
        }),
        model: text(&policy()["model"]).into(),
        harness: text(&policy()["harness"]).into(),
        settings_digest: text(&policy()["settings_digest"]).into(),
        wrong_action: false,
        failed_undo: false,
    }
}

fn promotion_id() -> String {
    format!("promote-{ACTION}")
}

#[test]
fn signed_admission_requires_both_thresholds_and_a_copy_rehearsal() {
    let f = Cases::new();
    let mut store = locked(&f);
    let unlocked = sign(successor(&store), SIGNER);
    let valid = promote_value(ACTION, &[], Some(&unlocked));
    for (path, bad) in [
        ("/measured/decisions", json!(199)),
        ("/measured/agreement_percent", json!(94)),
        ("/undo_exercised_on", json!([])),
    ] {
        let mut value = valid.clone();
        *value.pointer_mut(path).unwrap() = bad;
        assert!(
            store
                .activate_version(&f.schema, &sign(value, SIGNER), at(2), &f.seeds())
                .is_err()
        );
    }
    assert!(
        store
            .activate_version(&f.schema, &document(&valid), at(2), &f.seeds())
            .is_err()
    );
    let thresholds = decode_signing_draft(include_str!(
        "../../../../tests/vectors/later/l1/thresholds.yaml"
    ))
    .unwrap();
    for name in [
        "illustration",
        "aisoc_agreement_projection",
        "vigil_synthetic_policy",
    ] {
        let mut value = valid.clone();
        value["threshold"] = json!({
            "decisions": thresholds[name]["decisions"],
            "agreement_percent": thresholds[name]["agreement_percent"]
        });
        value["measured"] = value["threshold"].clone();
        let policy = document(&value);
        let policy = crate::later::l1::Promotion::new(&policy);
        assert!(policy.qualifies());
        let mut observed = observation(3);
        let compared = thresholds[name]["decisions"].as_u64().unwrap();
        let agreed = thresholds[name]["agreed"].as_u64().unwrap();
        observed.agreement = Some(Agreement { compared, agreed });
        assert_eq!(policy.assess(&observed), None, "{name}");
        observed.agreement = Some(Agreement {
            compared,
            agreed: agreed - 1,
        });
        assert_eq!(
            policy.assess(&observed),
            Some(Demotion::InsufficientAgreement),
            "{name}"
        );
    }
}

#[test]
fn grant_list_null_unlock_retains_a1_and_the_whole_activation() {
    let f = Cases::new();
    let mut store = locked(&f);
    let proposed = sign(promote_value(ACTION, SUPPORT, None), SIGNER);
    activate(&f, &mut store, &proposed, 2);
    for id in SUPPORT {
        activate_grant(&f, &mut store, id, ACTION);
    }
    assert_eq!(
        f.request(&mut store, 4).value()["document"]["autonomy"],
        "A1"
    );
    assert!(f.members(&store, 4).contains(&hash(proposed.value())));
    assert_eq!(
        store.promotion_history().next().unwrap().value()["document"],
        *proposed.value()
    );
    let unlocked = sign(successor(&store), SIGNER);
    assert!(
        store
            .activate_version(&f.schema, &unlocked, at(4), &f.seeds())
            .is_err()
    );
}

#[test]
fn only_the_exact_signed_unlocked_version_is_supported() {
    let f = Cases::new();
    let mut store = locked(&f);
    let unlocked = sign(successor(&store), SIGNER);
    let promoted = sign(promote_value(ACTION, &[], Some(&unlocked)), SIGNER);
    activate(&f, &mut store, &promoted, 2);
    let mut other = successor(&store);
    other["preconditions"] = json!(["true"]);
    let different = sign(other, SIGNER);
    assert_ne!(hash(unlocked.value()), hash(different.value()));
    assert!(
        store
            .activate_version(&f.schema, &different, at(3), &f.seeds())
            .is_err()
    );
    let mut unsigned = unlocked.value().clone();
    unsigned["signatures"] = json!([]);
    assert!(
        store
            .activate_version(&f.schema, &document(&unsigned), at(3), &f.seeds())
            .is_err()
    );
    activate(&f, &mut store, &unlocked, 3);
    assert_eq!(store.version(Kind::ActionType, ACTION), Some(&unlocked));
}

#[test]
fn demotion_is_scoped_durable_and_requires_separate_signed_lifts() {
    type Trigger = (Demotion, fn(&mut Observation));
    let triggers: [Trigger; 6] = [
        (Demotion::InsufficientAgreement, |r| {
            r.agreement = Some(Agreement {
                compared: 20,
                agreed: 18,
            })
        }),
        (Demotion::WrongAction, |r| r.wrong_action = true),
        (Demotion::FailedUndo, |r| r.failed_undo = true),
        (Demotion::ModelChanged, |r| r.model.push_str("-changed")),
        (Demotion::HarnessChanged, |r| r.harness.push_str("-changed")),
        (Demotion::SettingsChanged, |r| {
            r.settings_digest.replace_range(7..8, "b")
        }),
    ];
    for (trigger, edit) in triggers {
        let f = Cases::new();
        let mut store = locked(&f);
        let unlocked = sign(successor(&store), SIGNER);
        let first = sign(promote_value(ACTION, SUPPORT, Some(&unlocked)), SIGNER);
        let other = sign(promote_value(OTHER, &["unaffected"], None), SIGNER);
        activate(&f, &mut store, &first, 2);
        activate(&f, &mut store, &other, 2);
        for grant in SUPPORT {
            activate_grant(&f, &mut store, grant, ACTION);
        }
        activate_grant(&f, &mut store, "unaffected", OTHER);
        activate(&f, &mut store, &unlocked, 3);
        assert_eq!(
            f.request(&mut store, 4).value()["document"]["autonomy"],
            "A3"
        );
        drop(store);
        let mut store = f.open().unwrap();
        if trigger == Demotion::WrongAction {
            // A second event in the same clock second must still tighten.
            assert!(
                store
                    .observe_promotion(&promotion_id(), observation(12), at(12))
                    .unwrap()
                    .is_empty()
            );
        }
        let mut report = observation(12);
        edit(&mut report);
        let stops = store
            .observe_promotion(&promotion_id(), report, at(12))
            .unwrap();
        assert_eq!(stops.len(), 3, "{trigger:?}");
        let raw = fs::read(
            f.root
                .path()
                .join("documents")
                .join(format!("l1-{}-check.json", &hash(first.value())[7..])),
        )
        .unwrap();
        let checkpoint: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(checkpoint["failure"], json!(trigger));
        for id in SUPPORT {
            assert_eq!(
                store.grant_status(id, at(12)).unwrap(),
                Some(GrantStatus::Paused)
            );
        }
        assert_eq!(
            store.grant_status("unaffected", at(12)).unwrap(),
            Some(GrantStatus::Active)
        );
        assert_eq!(
            f.request(&mut store, 12).value()["document"]["autonomy"],
            "A1"
        );
        drop(store);
        let mut store = f.open().unwrap();
        assert!(
            store
                .observe_promotion(&promotion_id(), observation(13), at(13))
                .unwrap()
                .is_empty()
        );
        let early = lift(&stops[0], 13, SIGNER);
        assert!(store.lift(&f.schema, &early, at(13), &f.seeds()).is_err());
        let mut replacement = first.value().clone();
        replacement["replaces"] = json!(hash(first.value()));
        let replacement = sign(replacement, SIGNER);
        activate(&f, &mut store, &replacement, 14);
        let members = f.members(&store, 14);
        assert!(members.contains(&hash(replacement.value())));
        assert!(!members.contains(&hash(first.value())));
        assert_eq!(
            f.request(&mut store, 14).value()["document"]["autonomy"],
            "A1"
        );
        let rejected = lift(&stops[0], 15, &[(SECOND, 2)]);
        assert!(
            store
                .lift(&f.schema, &rejected, at(15), &f.seeds())
                .is_err()
        );
        store
            .lift(&f.schema, &lift(&stops[0], 15, SIGNER), at(15), &f.seeds())
            .unwrap();
        assert_eq!(
            f.request(&mut store, 15).value()["document"]["autonomy"],
            "A1"
        );
        store
            .lift(&f.schema, &lift(&stops[1], 16, SIGNER), at(16), &f.seeds())
            .unwrap();
        assert_eq!(
            store.grant_status(SUPPORT[0], at(16)).unwrap(),
            Some(GrantStatus::Active)
        );
        assert_eq!(
            store.grant_status(SUPPORT[1], at(16)).unwrap(),
            Some(GrantStatus::Paused)
        );
        assert_eq!(
            f.request(&mut store, 16).value()["document"]["autonomy"],
            "A3"
        );
        assert_eq!(store.promotion_history().count(), 8);
    }
}

#[test]
fn restart_keeps_the_renewed_deadline_and_live_intake_demotes_on_no_data() {
    let f = Cases::new();
    let mut store = locked(&f);
    let promoted = sign(promote_value(ACTION, SUPPORT, None), SIGNER);
    activate(&f, &mut store, &promoted, 2);
    for id in SUPPORT {
        activate_grant(&f, &mut store, id, ACTION);
    }
    assert!(
        store
            .observe_promotion(&promotion_id(), observation(10), at(10))
            .unwrap()
            .is_empty()
    );
    drop(store);
    let mut store = f.open().unwrap();
    assert!(
        store
            .observe_promotion(&promotion_id(), observation(10), at(11))
            .is_err()
    );
    assert_eq!(
        store.policy_digest_and_deadline(at(19)).unwrap().1,
        Some(at(20))
    );
    assert!(store.compile(&f.schema, at(20)).is_err());
    assert_eq!(
        f.request(&mut store, 20).value()["document"]["autonomy"],
        "A1"
    );
    assert_eq!(
        store.grant_status(SUPPORT[0], at(20)).unwrap(),
        Some(GrantStatus::Paused)
    );
    assert_eq!(store.promotion_history().count(), 4);
}

#[test]
fn reopening_completes_an_interrupted_demotion_before_deciding() {
    use crate::later::l1::ISSUER;

    let f = Cases::new();
    let mut store = locked(&f);
    let promoted = sign(promote_value(ACTION, SUPPORT, None), SIGNER);
    activate(&f, &mut store, &promoted, 2);
    for id in SUPPORT {
        activate_grant(&f, &mut store, id, ACTION);
    }
    let hash = hash(promoted.value());
    let prefix = format!("l1-{}", &hash[7..]);
    let documents = f.root.path().join("documents");
    storage::write(
        &documents,
        &format!("{prefix}-check.json"),
        &json!({"observation":null,"last_sample":null,"failure":"wrong_action"}),
    )
    .unwrap();
    let lock = format!("{prefix}-lock");
    store
        .commit_restriction(
            &lock,
            json!({"lock":{"id":lock,"highest":"A1","action_types":[ACTION]}}),
            ISSUER,
            at(5),
        )
        .unwrap();
    drop(store);
    let mut store = f.open().unwrap();
    assert!(store.compile(&f.schema, at(5)).is_err());
    assert_eq!(
        f.request(&mut store, 5).value()["document"]["autonomy"],
        "A1"
    );
    assert!(store.recheck_promotions(at(5)).unwrap().is_empty());
    assert_eq!(store.promotion_history().count(), 4);
    for grant in SUPPORT {
        assert_eq!(
            store.grant_status(grant, at(5)).unwrap(),
            Some(GrantStatus::Paused)
        );
    }
}
