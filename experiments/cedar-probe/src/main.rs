use cedar_policy::*;
use serde_json::json;
use std::str::FromStr;

const SCHEMA: &str = r#"
entity Agent;
entity Asset = { kind: String, criticality: Long, tags: Set<String> };
type GateContext = {
  level: Long,              // autonomy level asked about: 3 act and hold, 2 act on a lease, 1 prepare
  band: Long,               // regret band the gate computed: 1 low, 2 moderate, 3 high
  strength: Long,           // finding strength: 1 one source, 2 corroborated, 3 checked mechanically
  ends_at_expiry: Bool,     // the action type declares a lease and restore is not none
  rate_limit_reached: Bool, // the action type's count for the last hour has reached its rate limit
};
action block_ip, revoke_credential, isolate_host, rebuild_host appliesTo {
  principal: [Agent], resource: [Asset], context: GateContext
};
"#;

// The shipped defaults as permits, and what lowers as forbids. In a forbid the level test comes first.
const DEFAULTS: &str = r#"
@id("default-low-mechanical")
permit(principal, action, resource) when { context.band == 1 && context.strength == 3 && context.level <= 3 };
@id("default-low-other")
permit(principal, action, resource) when { context.band == 1 && context.strength < 3 && context.level <= 2 };
@id("default-moderate-strong")
permit(principal, action, resource) when { context.band == 2 && context.strength >= 2 && context.level <= 2 };
@id("default-moderate-single")
permit(principal, action, resource) when { context.band == 2 && context.strength == 1 && context.level <= 1 };
@id("default-high")
permit(principal, action, resource) when { context.band == 3 && context.strength >= 2 && context.level <= 1 };
@id("protected-critical")
forbid(principal, action, resource) when { context.level > 1 && resource.criticality == 3 };
@id("protected-partner")
forbid(principal, action, resource) when { context.level > 1 && resource.tags.contains("partner") };
@id("rate-limit-reached")
forbid(principal, action, resource) when { context.level > 1 && context.rate_limit_reached };
@id("nothing-to-end-at-expiry")
forbid(principal, action, resource) when { context.level == 2 && !context.ends_at_expiry };
"#;

// A grant: action types, a scope, a level and a strength. This one says highest_band: high.
const GRANT: &str = r#"
@id("grant-rebuild-lab")
permit(principal, action == Action::"rebuild_host", resource)
when { context.level <= 3 && context.strength >= 3 && resource.kind == "lab" };
"#;

// The same grant with no highest_band: the compiler adds a band test that stops at the moderate band.
const GRANT_DEFAULT_BAND: &str = r#"
@id("grant-rebuild-lab-default-band")
permit(principal, action == Action::"rebuild_host", resource)
when { context.level <= 3 && context.band <= 2 && context.strength >= 3 && resource.kind == "lab" };
"#;

const LOCK: &str = r#"
@id("lock-high-band")
forbid(principal, action, resource) when { context.level > 1 && context.band == 3 };
"#;

const ENTITIES: &str = r#"[
 {"uid":{"type":"Agent","id":"planner-1"},"attrs":{},"parents":[]},
 {"uid":{"type":"Asset","id":"203.0.113.40"},"attrs":{"kind":"ip_address","criticality":0,"tags":[]},"parents":[]},
 {"uid":{"type":"Asset","id":"key-svc-backup"},"attrs":{"kind":"credential","criticality":1,"tags":[]},"parents":[]},
 {"uid":{"type":"Asset","id":"ws-0412"},"attrs":{"kind":"workstation","criticality":1,"tags":[]},"parents":[]},
 {"uid":{"type":"Asset","id":"dc-01"},"attrs":{"kind":"server","criticality":3,"tags":["domain-controller"]},"parents":[]},
 {"uid":{"type":"Asset","id":"lab-07"},"attrs":{"kind":"lab","criticality":1,"tags":[]},"parents":[]},
 {"uid":{"type":"Asset","id":"partner-billing-gw"},"attrs":{"kind":"outside_address","criticality":2,"tags":["partner"]},"parents":[]}
]"#;

// An entity whose criticality fact is missing, as when the estate map could not read it.
const ENTITIES_GAP: &str = r#"[
 {"uid":{"type":"Agent","id":"planner-1"},"attrs":{},"parents":[]},
 {"uid":{"type":"Asset","id":"dc-01"},"attrs":{"kind":"server","tags":["domain-controller"]},"parents":[]}
]"#;

fn policies(parts: &[&str]) -> PolicySet {
    // Use the @id annotation as the policy id so diagnostics name the grant or lock.
    let mut set = PolicySet::new();
    let parsed = PolicySet::from_str(&parts.concat()).expect("parse");
    for p in parsed.policies() {
        let id = p.annotation("id").expect("every policy carries @id").to_string();
        set.add(p.new_id(PolicyId::new(id))).expect("add");
    }
    set
}

struct Outcome { level: i64, by: Vec<String>, errors: Vec<String> }

// One request: the action, the target, and what the gate computed or keeps for it.
struct Ask<'a> { action: &'a str, asset: &'a str, band: i64, strength: i64, ends_at_expiry: bool, rate_limit_reached: bool }

fn ask(ps: &PolicySet, es: &Entities, schema: Option<&Schema>, q: &Ask) -> Result<Outcome, String> {
    let p = EntityUid::from_str(r#"Agent::"planner-1""#).unwrap();
    let a = EntityUid::from_str(&format!(r#"Action::"{}""#, q.action)).unwrap();
    let r = EntityUid::from_str(&format!(r#"Asset::"{}""#, q.asset)).unwrap();
    let mut errors = vec![];
    for level in [3i64, 2, 1] {
        let ctx = Context::from_json_value(json!({"level":level,"band":q.band,"strength":q.strength,
            "ends_at_expiry":q.ends_at_expiry,"rate_limit_reached":q.rate_limit_reached}), schema.map(|s| (s, &a)))
            .map_err(|e| e.to_string())?;
        let req = Request::new(p.clone(), a.clone(), r.clone(), ctx, schema).map_err(|e| e.to_string())?;
        let resp = Authorizer::new().is_authorized(&req, ps, es);
        errors.extend(resp.diagnostics().errors().map(|e| e.to_string()));
        if resp.decision() == Decision::Allow {
            let mut by: Vec<String> = resp.diagnostics().reason().map(|id| id.to_string()).collect();
            by.sort(); // Cedar returns the ids in no fixed order
            return Ok(Outcome { level, by, errors });
        }
    }
    Ok(Outcome { level: 0, by: vec![], errors })
}

fn show(label: &str, o: Result<Outcome, String>) {
    match o {
        Err(e) => println!("{label:<62} REFUSED before evaluation: {}", e.lines().next().unwrap_or("")),
        Ok(o) => {
            println!("{label:<62} A{} by {:?}{}", o.level, o.by,
                if o.errors.is_empty() { String::new() } else { format!("  POLICY ERRORS: {}", o.errors.len()) });
            for e in o.errors.iter().take(1) { println!("{:<62}   first error: {}", "", e.lines().next().unwrap_or("")); }
        }
    }
}

fn main() {
    let (schema, _w) = Schema::from_cedarschema_str(SCHEMA).expect("schema");
    let base = policies(&[DEFAULTS, GRANT]);
    let default_band = policies(&[DEFAULTS, GRANT_DEFAULT_BAND]);
    let locked = policies(&[DEFAULTS, GRANT, LOCK]);

    let all = policies(&[DEFAULTS, GRANT, GRANT_DEFAULT_BAND, LOCK]);
    let v = Validator::new(schema.clone()).validate(&all, ValidationMode::Strict);
    println!("strict validation passed: {}  (errors {}, warnings {})",
        v.validation_passed(), v.validation_errors().count(), v.validation_warnings().count());

    let es = Entities::from_json_str(ENTITIES, Some(&schema)).expect("entities");
    let s = Some(&schema);
    let q = |action, asset, band, strength, ends_at_expiry, rate_limit_reached|
        Ask { action, asset, band, strength, ends_at_expiry, rate_limit_reached };

    println!("\n-- decisions (highest autonomy level any policy allows)");
    show("ban a brute-force source: low band, mechanical, leased",
        ask(&base, &es, s, &q("block_ip", "203.0.113.40", 1, 3, true, false)));
    show("block a registered partner address (protected target)",
        ask(&base, &es, s, &q("block_ip", "partner-billing-gw", 2, 3, true, false)));
    show("revoke a leaked credential: low band, mechanical, no lease",
        ask(&base, &es, s, &q("revoke_credential", "key-svc-backup", 1, 3, false, false)));
    show("revoke a leaked credential: moderate band, corroborated, no lease",
        ask(&base, &es, s, &q("revoke_credential", "key-svc-backup", 2, 2, false, false)));
    show("isolate a workstation: moderate band, corroborated",
        ask(&base, &es, s, &q("isolate_host", "ws-0412", 2, 2, true, false)));
    show("isolate a workstation: moderate band, one source",
        ask(&base, &es, s, &q("isolate_host", "ws-0412", 2, 1, true, false)));
    show("isolate a domain controller (protected target)",
        ask(&base, &es, s, &q("isolate_host", "dc-01", 2, 2, true, false)));
    show("isolate a workstation with the rate limit reached",
        ask(&base, &es, s, &q("isolate_host", "ws-0412", 2, 2, true, true)));
    show("rebuild a host: high band, one source",
        ask(&base, &es, s, &q("rebuild_host", "ws-0412", 3, 1, false, false)));
    show("rebuild a lab host under a grant with highest_band: high",
        ask(&base, &es, s, &q("rebuild_host", "lab-07", 3, 3, false, false)));
    show("rebuild a lab host under the grant with no highest_band",
        ask(&default_band, &es, s, &q("rebuild_host", "lab-07", 3, 3, false, false)));
    show("rebuild a lab host, highest_band: high, high band locked",
        ask(&locked, &es, s, &q("rebuild_host", "lab-07", 3, 3, false, false)));

    println!("\n-- a fact the estate map could not read");
    match Entities::from_json_str(ENTITIES_GAP, Some(&schema)) {
        Ok(_) => println!("with the schema: entities accepted (unexpected)"),
        Err(e) => println!("with the schema: entity data rejected before any decision: {}", e.to_string().lines().next().unwrap_or("")),
    }
    let gap = Entities::from_json_str(ENTITIES_GAP, None).expect("entities without schema");
    show("without the schema: isolate the domain controller",
        ask(&base, &gap, None, &q("isolate_host", "dc-01", 2, 2, true, false)));
}
