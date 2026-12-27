use super::*;
use homefield::{
    authority::canonical::document_hash,
    later::l10::{Withdrawal, canonical_definition, definition_hash},
};

const PINNED: &str = "adapter:repair-fixture";
const OTHER_ADAPTER: &str = "adapter:other-fixture";
const TOOL: &str = "repair_fixture";

#[derive(Default)]
struct Tools {
    definition: Mutex<Option<Value>>,
    effects: AtomicUsize,
}

struct ToolEstate(Arc<Tools>);

impl LocalEstate for ToolEstate {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        matches!(operation.adapter, PINNED | OTHER_ADAPTER)
            && operation.action_type == ACTION
            && operation.target == PRIMARY
            && operation.verb == TOOL
    }

    fn tool_definition(&self, adapter: &str, tool: &str) -> Option<io::Result<Value>> {
        (matches!(adapter, PINNED | OTHER_ADAPTER) && tool == TOOL).then(|| {
            self.0
                .definition
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| io::Error::other("fixture definition unavailable"))
        })
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        self.0.effects.fetch_add(1, Ordering::Relaxed);
        Ok(Effect {
            at: attempt.at,
            result: ResultKind::Applied,
            before: serde_json::Map::new(),
            after: serde_json::Map::new(),
        })
    }
}

#[derive(Default)]
struct ToolAdapter<'a, const OTHER: bool> {
    issued: usize,
    before_apply: Option<&'a dyn Fn()>,
}

impl<const OTHER: bool> Adapter for ToolAdapter<'_, OTHER> {
    const ID: &'static str = if OTHER { OTHER_ADAPTER } else { PINNED };
    const ACTION_TYPE: &'static str = ACTION;

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        self.issued += 1;
        if let Some(before_apply) = self.before_apply {
            before_apply();
        }
        capability.apply(operation)
    }
}

fn install(fixture: &Fixture) -> (Decisions<'_>, DateTime<Utc>) {
    success(fixture.install(&fixture.owner));
    harden_preparation::activate_with(fixture, |id, action| {
        if id == ACTION {
            action["verb"] = json!(TOOL);
        }
    });
    decisions_for(fixture)
}

fn draft(definition: &Value, replaces: Option<&str>) -> Value {
    json!({
        "kind":"tool_pin", "spec":"adf/0.1", "id":"repair-fixture", "adapter": PINNED,
        "tool": TOOL, "definition_hash": definition_hash(definition).unwrap(),
        "replaces": replaces, "signatures": []
    })
}

fn sign_pin(fixture: &Fixture, draft: Value) -> Document {
    let path = fixture.draft_file("tool-pin.json", draft);
    let signed = fixture.sign(&fixture.owner, "person:owner", &path);
    parsed(&documents(&signed))
}

fn load_pin(
    issuer: &LocalIssuer<ToolEstate>,
    decisions: &Decisions<'_>,
    store: &mut AuthorityStore,
    pin: &Document,
) -> Result<homefield::authority::store::ActivationReceipt, homefield::authority::store::StoreError>
{
    let repair = parsed(&decisions.request(PRIMARY));
    let mut undo = decisions.request(PRIMARY);
    undo["action_type"] = json!("restore_configuration");
    let undo = parsed(&undo);
    let witnesses = [("repair", &repair), ("restore", &undo)].map(|(id, request)| WitnessSeed {
        id,
        request,
        estate: Some(&decisions.snapshot),
        findings: &[],
        rechecks: &decisions.rechecks,
    });
    issuer.load_tool_pin(store, &decisions.schema, pin, &witnesses)
}

fn definitions() -> (Value, Value) {
    let before = include_str!("../../vectors/later/l10/definition.json");
    let after = include_str!("../../vectors/later/l10/replacement.json");
    (
        serde_json::from_str(before).unwrap(),
        serde_json::from_str(after).unwrap(),
    )
}

#[test]
fn proposal_withdrawal_survives_restart_and_replacement_requires_fresh_authority() {
    let fixture = Fixture::new();
    let (decisions, now) = install(&fixture);
    let (original, changed) = definitions();
    let tools = Arc::new(Tools::default());
    *tools.definition.lock().unwrap() = Some(original.clone());
    let issuer = || {
        LocalIssuer::new(
            ledger_key(&fixture),
            ToolEstate(Arc::clone(&tools)),
            move || now,
        )
    };
    let local = issuer();
    let mut store = open_store(&fixture);
    let baseline = store
        .compile(&decisions.schema, now)
        .unwrap()
        .member_hashes()
        .to_vec();
    let pin = sign_pin(&fixture, draft(&original, None));
    let pin_hash = document_hash(pin.value()).unwrap();
    assert!(
        store
            .activate_version(&decisions.schema, &pin, now, &[])
            .is_err()
    );
    let unchecked = local.load_tool_pin(&mut store, &decisions.schema, &pin, &[]);
    assert!(matches!(
        unchecked,
        Err(homefield::authority::store::StoreError::Candidate(_))
    ));
    assert!(store.version(Kind::ToolPin, "repair-fixture").is_none());
    load_pin(&local, &decisions, &mut store, &pin).unwrap();
    local.load_pinned_tool(&mut store, PINNED, TOOL).unwrap();
    let mut members = baseline;
    members.push(pin_hash.clone());
    members.sort();
    let compiled = store.compile(&decisions.schema, now).unwrap();
    assert_eq!(compiled.member_hashes(), members);
    let with_pin = compiled.policy_digest().to_owned();

    let allow = decisions.allow(&mut store, PRIMARY, now);
    assert_eq!(allow.value()["document"]["policy_digest"], with_pin);
    let request_value = decisions.request(PRIMARY);
    let old_question = decisions.decide(&mut store, &request_value, now, None);
    store
        .answer(&decisions.answer(&old_question, "approve", now), now)
        .unwrap();
    let dispatch = decisions.dispatcher();
    let mut adapter = ToolAdapter::<false>::default();
    let mut unrelated = ToolAdapter::<true>::default();
    assert_eq!(
        dispatch
            .execute(&mut store, &local, request(&allow, None), &mut unrelated)
            .unwrap_err(),
        ActuationError::Unauthorized
    );
    assert_eq!(unrelated.issued, 0);

    *tools.definition.lock().unwrap() = Some(changed.clone());
    assert_eq!(
        dispatch
            .execute(&mut store, &local, request(&allow, None), &mut adapter)
            .unwrap_err(),
        ActuationError::Unauthorized
    );
    assert_eq!(adapter.issued, 0);
    assert_eq!(tools.effects.load(Ordering::Relaxed), 0);
    let replacement_draft = draft(&changed, Some(&pin_hash));
    assert!(load_pin(&local, &decisions, &mut store, &parsed(&replacement_draft)).is_err());
    let unrelated_pin = sign_pin(&fixture, {
        let mut value = replacement_draft.clone();
        value["tool"] = json!("unrelated_tool");
        value
    });
    assert!(load_pin(&local, &decisions, &mut store, &unrelated_pin).is_err());
    drop(store);
    drop(local);

    *tools.definition.lock().unwrap() = Some(original.clone());
    let report = value(fixture.use_install("tool-review", &[OsStr::new(PINNED), OsStr::new(TOOL)]));
    assert_eq!(report["reason"], "DefinitionChanged");
    assert_eq!(report["changes"][0]["field"], "inputSchema");
    assert_eq!(report["changes"].as_array().unwrap().len(), 1);
    let mut store = open_store(&fixture);
    let local = issuer();
    assert_eq!(
        local.load_pinned_tool(&mut store, PINNED, TOOL),
        Err(ActuationError::Unauthorized)
    );
    let review = store.tool_review(PINNED, TOOL).unwrap().unwrap();
    assert_eq!(review.reason, Withdrawal::DefinitionChanged);
    assert_eq!(review.reviewed, canonical_definition(&original).unwrap());
    assert_eq!(
        review.observed,
        Some(canonical_definition(&changed).unwrap())
    );
    assert_eq!(
        dispatch
            .execute(&mut store, &local, request(&allow, None), &mut adapter)
            .unwrap_err(),
        ActuationError::Unauthorized
    );
    assert_eq!(adapter.issued, 0);

    let replacement = sign_pin(&fixture, replacement_draft);
    assert!(load_pin(&local, &decisions, &mut store, &replacement).is_err());
    *tools.definition.lock().unwrap() = Some(changed);
    load_pin(&local, &decisions, &mut store, &replacement).unwrap();
    local.load_pinned_tool(&mut store, PINNED, TOOL).unwrap();
    assert!(store.tool_review(PINNED, TOOL).unwrap().is_none());
    let new_hash = document_hash(replacement.value()).unwrap();
    let compiled = store.compile(&decisions.schema, now).unwrap();
    assert!(!compiled.member_hashes().contains(&pin_hash));
    assert!(compiled.member_hashes().contains(&new_hash));
    assert_ne!(compiled.policy_digest(), with_pin);

    let replay = decisions.decide(&mut store, &request_value, now, Some(hash(&old_question)));
    assert_eq!(replay.value()["document"]["outcome"], "allow");
    for stale in [&allow, &replay] {
        assert_eq!(
            dispatch
                .execute(&mut store, &local, request(stale, None), &mut adapter)
                .unwrap_err(),
            ActuationError::Unauthorized
        );
    }
    assert_eq!(adapter.issued, 0);
    let fresh = decisions.allow(&mut store, PRIMARY, now);
    let executed = dispatch
        .execute(&mut store, &local, request(&fresh, None), &mut adapter)
        .unwrap();
    assert_eq!(executed.value()["event"], "carried_out");
    assert_eq!(adapter.issued, 1);
    assert_eq!(tools.effects.load(Ordering::Relaxed), 1);

    let claim = fs::read_dir(fixture.root.join("evidence/.claims"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let checked: Value = serde_json::from_slice(&fs::read(claim.path()).unwrap()).unwrap();
    assert_eq!(checked["checked_tool"]["pin"], new_hash);
    assert_eq!(
        checked["checked_tool"]["definition"],
        replacement.value()["definition_hash"]
    );
}

#[test]
fn proposal_unreadable_definition_is_checked_again_at_effect_start() {
    let fixture = Fixture::new();
    let (decisions, now) = install(&fixture);
    let (definition, _) = definitions();
    let tools = Arc::new(Tools::default());
    *tools.definition.lock().unwrap() = Some(definition.clone());
    let local = LocalIssuer::new(
        ledger_key(&fixture),
        ToolEstate(Arc::clone(&tools)),
        move || now,
    );
    let mut store = open_store(&fixture);
    let pin = sign_pin(&fixture, draft(&definition, None));
    load_pin(&local, &decisions, &mut store, &pin).unwrap();
    let allow = decisions.allow(&mut store, PRIMARY, now);
    let remove = || *tools.definition.lock().unwrap() = None;
    let mut adapter = ToolAdapter::<false> {
        issued: 0,
        before_apply: Some(&remove),
    };
    assert_eq!(
        decisions
            .dispatcher()
            .execute(&mut store, &local, request(&allow, None), &mut adapter)
            .unwrap_err(),
        ActuationError::Unauthorized
    );
    assert_eq!(adapter.issued, 1);
    assert_eq!(tools.effects.load(Ordering::Relaxed), 0);
    let review = store.tool_review(PINNED, TOOL).unwrap().unwrap();
    assert_eq!(review.reason, Withdrawal::DefinitionUnreadable);
    assert!(review.observed.is_none());
    assert_eq!(
        local.load_pinned_tool(&mut store, PINNED, TOOL),
        Err(ActuationError::Unauthorized)
    );
}

#[test]
fn proposal_unreadable_pin_withdraws_only_its_tool() {
    let fixture = Fixture::new();
    let (decisions, now) = install(&fixture);
    let (definition, _) = definitions();
    let tools = Arc::new(Tools::default());
    *tools.definition.lock().unwrap() = Some(definition.clone());
    let local = LocalIssuer::new(
        ledger_key(&fixture),
        ToolEstate(Arc::clone(&tools)),
        move || now,
    );
    let mut store = open_store(&fixture);
    let first = sign_pin(&fixture, draft(&definition, None));
    load_pin(&local, &decisions, &mut store, &first).unwrap();
    let mut independent = draft(&definition, None);
    independent["adapter"] = json!(OTHER_ADAPTER);
    independent["id"] = json!("independent-fixture");
    let independent = sign_pin(&fixture, independent);
    load_pin(&local, &decisions, &mut store, &independent).unwrap();
    let allow = decisions.allow(&mut store, PRIMARY, now);

    let digest = document_hash(first.value()).unwrap();
    let path = fixture
        .root
        .join("documents")
        .join(format!("{}.json", digest.strip_prefix("sha256:").unwrap()));
    let original = fs::read(&path).unwrap();
    let mut corrupt = first.value().clone();
    corrupt["signatures"] = json!([]);
    fs::write(&path, corrupt.to_string()).unwrap();
    let mut blocked = ToolAdapter::<false>::default();
    let dispatch = decisions.dispatcher();
    assert_eq!(
        dispatch
            .execute(&mut store, &local, request(&allow, None), &mut blocked)
            .unwrap_err(),
        ActuationError::Unauthorized
    );
    assert_eq!(blocked.issued, 0);
    assert_eq!(
        store.tool_review(PINNED, TOOL).unwrap().unwrap().reason,
        Withdrawal::PinUnreadable
    );
    fs::write(path, original).unwrap();
    assert_eq!(
        local.load_pinned_tool(&mut store, PINNED, TOOL),
        Err(ActuationError::Unauthorized)
    );
    let mut permitted = ToolAdapter::<true>::default();
    dispatch
        .execute(&mut store, &local, request(&allow, None), &mut permitted)
        .unwrap();
    assert_eq!(permitted.issued, 1);
    assert_eq!(tools.effects.load(Ordering::Relaxed), 1);
}

#[test]
fn proposal_signed_successor_recovers_unreadable_predecessor_state() {
    for corrupt in [None, Some(b"malformed".as_slice())] {
        let fixture = Fixture::new();
        let (decisions, now) = install(&fixture);
        let (definition, replacement_definition) = definitions();
        let tools = Arc::new(Tools::default());
        *tools.definition.lock().unwrap() = Some(definition.clone());
        let issuer = LocalIssuer::new(
            ledger_key(&fixture),
            ToolEstate(Arc::clone(&tools)),
            move || now,
        );
        let mut store = open_store(&fixture);
        let current = sign_pin(&fixture, draft(&definition, None));
        load_pin(&issuer, &decisions, &mut store, &current).unwrap();
        let stale = decisions.allow(&mut store, PRIMARY, now);
        let current_hash = document_hash(current.value()).unwrap();
        let state = fixture.root.join("tool-pins").join(format!(
            "{}.json",
            current_hash.strip_prefix("sha256:").unwrap()
        ));
        match corrupt {
            Some(bytes) => fs::write(&state, bytes).unwrap(),
            None => fs::remove_file(&state).unwrap(),
        }
        drop(store);
        let mut store = open_store(&fixture);
        let dispatch = decisions.dispatcher();
        let mut adapter = ToolAdapter::<false>::default();
        assert_eq!(
            issuer.load_pinned_tool(&mut store, PINNED, TOOL),
            Err(ActuationError::Unavailable)
        );
        assert_eq!(
            dispatch.execute(&mut store, &issuer, request(&stale, None), &mut adapter),
            Err(ActuationError::Unavailable)
        );
        assert_eq!(adapter.issued, 0);

        *tools.definition.lock().unwrap() = Some(replacement_definition.clone());
        let successor = draft(&replacement_definition, Some(&current_hash));
        assert!(load_pin(&issuer, &decisions, &mut store, &parsed(&successor)).is_err());
        let wrong_predecessor = sign_pin(&fixture, draft(&replacement_definition, None));
        assert!(load_pin(&issuer, &decisions, &mut store, &wrong_predecessor).is_err());
        assert_eq!(
            store
                .version(Kind::ToolPin, "repair-fixture")
                .unwrap()
                .value(),
            current.value()
        );

        let successor = sign_pin(&fixture, successor);
        load_pin(&issuer, &decisions, &mut store, &successor).unwrap();
        assert_eq!(fs::read(&state).ok().as_deref(), corrupt);
        drop(store);
        let mut store = open_store(&fixture);
        issuer.load_pinned_tool(&mut store, PINNED, TOOL).unwrap();
        assert_eq!(
            dispatch.execute(&mut store, &issuer, request(&stale, None), &mut adapter),
            Err(ActuationError::Unauthorized)
        );
        assert_eq!(adapter.issued, 0);
        let fresh = decisions.allow(&mut store, PRIMARY, now);
        dispatch
            .execute(&mut store, &issuer, request(&fresh, None), &mut adapter)
            .unwrap();
        assert_eq!(adapter.issued, 1);
        assert_eq!(tools.effects.load(Ordering::Relaxed), 1);
    }
}
