use cedar_policy::*;
use serde_json::json;
use std::str::FromStr;

const SCHEMA: &str = r#"
entity Agent = { origin: String };
entity Asset = { kind: String, criticality: Long, tags: Set<String> };
type GateContext = {
  level: Long,        // autonomy level asked about: 3 act and hold, 2 act on a lease, 1 prepare
  band: Long,         // regret band the gate computed: 1 low, 2 moderate, 3 high
  strength: Long,     // finding strength: 1 one source, 2 corroborated, 3 checked mechanically
  position: String,   // outside | foothold | established
  budget_left: Long,
  on_call: Bool,
};
action block_source, isolate_host, rebuild_host appliesTo {
  principal: [Agent], resource: [Asset], context: GateContext
};
"#;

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
forbid(principal, action, resource) when { resource.criticality == 3 && context.level > 1 };
@id("budget-spent")
forbid(principal, action, resource) when { context.budget_left <= 0 && context.level > 1 };
"#;

const GRANT: &str = r#"
@id("grant-rebuild-lab")
@lease("4h")
@signed_by("security-lead, it-operations-lead")
permit(principal, action == Action::"rebuild_host", resource)
when { resource.kind == "lab" && context.strength == 3 && context.level <= 3 && principal.origin == "unattended_agent" };
"#;

const LOCK: &str = r#"
@id("lock-high-band")
forbid(principal, action, resource) when { context.band == 3 && context.level > 1 };
"#;

const ENTITIES: &str = r#"[
 {"uid":{"type":"Agent","id":"planner-1"},"attrs":{"origin":"unattended_agent"},"parents":[]},
 {"uid":{"type":"Asset","id":"edge-fw"},"attrs":{"kind":"firewall","criticality":2,"tags":[]},"parents":[]},
 {"uid":{"type":"Asset","id":"ws-0412"},"attrs":{"kind":"workstation","criticality":1,"tags":[]},"parents":[]},
 {"uid":{"type":"Asset","id":"dc-01"},"attrs":{"kind":"server","criticality":3,"tags":["domain-controller"]},"parents":[]},
 {"uid":{"type":"Asset","id":"lab-07"},"attrs":{"kind":"lab","criticality":1,"tags":[]},"parents":[]}
]"#;

// An entity whose criticality fact is missing, as when the estate map could not read it.
const ENTITIES_GAP: &str = r#"[
 {"uid":{"type":"Agent","id":"planner-1"},"attrs":{"origin":"unattended_agent"},"parents":[]},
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

fn ask(ps: &PolicySet, es: &Entities, schema: Option<&Schema>, action: &str, asset: &str,
       band: i64, strength: i64, position: &str, budget: i64) -> Result<Outcome, String> {
    let p = EntityUid::from_str(r#"Agent::"planner-1""#).unwrap();
    let a = EntityUid::from_str(&format!(r#"Action::"{action}""#)).unwrap();
    let r = EntityUid::from_str(&format!(r#"Asset::"{asset}""#)).unwrap();
    let mut errors = vec![];
    for level in [3i64, 2, 1] {
        let ctx = Context::from_json_value(json!({"level":level,"band":band,"strength":strength,
            "position":position,"budget_left":budget,"on_call":true}), schema.map(|s| (s, &a)))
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

fn show(label: &str, o: Result<Outcome, String>, ps: &PolicySet) {
    match o {
        Err(e) => println!("{label:<58} REFUSED before evaluation: {}", e.lines().next().unwrap_or("")),
        Ok(o) => {
            let lease = o.by.iter().filter_map(|id| ps.annotation(&PolicyId::new(id), "lease")).next();
            println!("{label:<58} A{} by {:?}{}{}", o.level, o.by,
                lease.map(|l| format!(" lease {l}")).unwrap_or_default(),
                if o.errors.is_empty() { String::new() } else { format!("  POLICY ERRORS: {}", o.errors.len()) });
            for e in o.errors.iter().take(1) { println!("{:<58}   first error: {}", "", e.lines().next().unwrap_or("")); }
        }
    }
}

fn main() {
    let (schema, _w) = Schema::from_cedarschema_str(SCHEMA).expect("schema");
    let base = policies(&[DEFAULTS, GRANT]);
    let locked = policies(&[DEFAULTS, GRANT, LOCK]);

    let v = Validator::new(schema.clone()).validate(&locked, ValidationMode::Strict);
    println!("strict validation passed: {}  (errors {}, warnings {})",
        v.validation_passed(), v.validation_errors().count(), v.validation_warnings().count());

    let es = Entities::from_json_str(ENTITIES, Some(&schema)).expect("entities");
    let s = Some(&schema);
    println!("\n-- decisions (highest autonomy level any policy allows)");
    show("ban a brute-force source: low band, mechanical", ask(&base,&es,s,"block_source","edge-fw",1,3,"outside",5), &base);
    show("isolate a workstation: moderate band, corroborated", ask(&base,&es,s,"isolate_host","ws-0412",2,2,"foothold",5), &base);
    show("isolate a workstation: moderate band, one source", ask(&base,&es,s,"isolate_host","ws-0412",2,1,"foothold",5), &base);
    show("isolate a domain controller (protected target)", ask(&base,&es,s,"isolate_host","dc-01",2,2,"foothold",5), &base);
    show("isolate a workstation with the budget spent", ask(&base,&es,s,"isolate_host","ws-0412",2,2,"foothold",0), &base);
    show("rebuild a host: high band, one source", ask(&base,&es,s,"rebuild_host","ws-0412",3,1,"established",5), &base);
    show("rebuild a lab host under a signed grant, no lock", ask(&base,&es,s,"rebuild_host","lab-07",3,3,"established",5), &base);
    show("rebuild a lab host under the same grant, band locked", ask(&locked,&es,s,"rebuild_host","lab-07",3,3,"established",5), &locked);

    println!("\n-- a fact the estate map could not read");
    match Entities::from_json_str(ENTITIES_GAP, Some(&schema)) {
        Ok(_) => println!("with the schema: entities accepted (unexpected)"),
        Err(e) => println!("with the schema: entity data rejected before any decision: {}", e.to_string().lines().next().unwrap_or("")),
    }
    let gap = Entities::from_json_str(ENTITIES_GAP, None).expect("entities without schema");
    show("without the schema: isolate the domain controller", ask(&base,&gap,None,"isolate_host","dc-01",2,2,"foothold",5), &base);
}
