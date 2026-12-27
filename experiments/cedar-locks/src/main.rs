//! A bounded query over policies emitted by Homefield's production compiler.

mod fixture;

use std::{error::Error, str::FromStr, time::Duration};

use cedar_policy::{Authorizer, Decision, Effect, EvalResult, PolicySet, Schema};
use cedar_policy_symcc::{
    CedarSymCompiler, CompiledPolicySet, CompiledSchema, solver::LocalSolver,
};
use fixture::Fixture;
use homefield::gate::{compiler::RuleKind, conditions::Level};
use tokio::{process::Command, time::timeout};

const SCHEMA: &str = r#"
entity Agent;
entity Asset { tags: Set<String>, criticality: Long };
action policy appliesTo {
    principal: [Agent], resource: [Asset],
    context: { level: Long, band: Long, strength: Long, action_type: String,
               reach_known: Bool, reached_limits: Set<String> }
};
"#;

// Independent of the compiler's policy IDs, AST and lock condition emission.
// Other reached-limit strings are irrelevant to every rule in this fixture.
const PROHIBITED: &str = r#"
permit(principal == Agent::"agent:responder-1", action == Action::"policy",
       resource == Asset::"condition") when {
    [2, 3].contains(context.level) && context.band == 2 && context.strength == 1
    && context.action_type == "rebuild_host" && context.reach_known
    && !context.reached_limits.contains("rate_limit:rebuild_host")
    && resource.tags == ["lab"] && resource.criticality == 0
};
"#;
const PERMIT_ALL: &str = r#"permit(principal, action == Action::"policy", resource);"#;
const TIME_LIMIT: Duration = Duration::from_secs(60);

const CASES: [(&str, bool, bool); 4] = [
    ("defaults", false, false),
    ("restriction", true, false),
    ("drop-defaults", false, true),
    ("drop-restriction", true, true),
];

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let selection = args.next();
    if args.next().is_some()
        || selection
            .as_ref()
            .is_some_and(|name| !CASES.iter().any(|case| case.0 == name))
    {
        return Err("expected defaults, restriction, drop-defaults, or drop-restriction".into());
    }
    let schema = Schema::from_cedarschema_str(SCHEMA)?.0;
    let compiled_schema = CompiledSchema::new(&schema)?;
    let mut environments = schema.request_envs();
    let env = environments
        .next()
        .ok_or("missing Cedar request environment")?;
    assert!(
        environments.next().is_none(),
        "expected one request environment"
    );
    let prohibited = PolicySet::from_str(PROHIBITED)?;
    let prohibited_symbolic = CompiledPolicySet::compile(&prohibited, &env, &compiled_schema)?;
    let fixture = Fixture::load();
    let mut passed = true;
    for (name, restriction, drop_lock) in CASES {
        if selection
            .as_deref()
            .is_some_and(|selected| selected != name)
        {
            continue;
        }
        let (policy, lock_source) = fixture.compile(restriction, drop_lock);
        let mut lock_only = PolicySet::from_str(PERMIT_ALL)?;
        for rule in policy.policies().policies() {
            let id: &str = rule.id().as_ref();
            let origin = &policy.rule_index()[id];
            if rule.effect() == Effect::Forbid
                && origin.kind == RuleKind::Lock
                && origin.document_hash == lock_source
            {
                lock_only.add(rule.clone())?;
            }
        }
        let expected = if drop_lock { "A3" } else { "A1" };
        let (_, decision) = fixture.replay(&policy, Level::A3);
        println!(
            "{name}/gate: {} {}",
            decision["autonomy"], decision["outcome"]
        );
        passed &= decision["autonomy"] == expected;

        // The full query checks the fixture's actual grants. The second query
        // checks the intended lock in isolation against the strongest permit,
        // so an unrelated deny cannot make an absent lock look preserved.
        for (obligation, tested) in [
            ("full-policy", policy.policies()),
            ("lock-coverage", &lock_only),
        ] {
            let result = async {
                let tested_symbolic = CompiledPolicySet::compile(tested, &env, &compiled_schema)?;
                let cvc5 = std::env::var_os("CVC5").ok_or("set CVC5 to the solver executable")?;
                let solver = LocalSolver::from_command(
                    Command::new(cvc5)
                        .args(["--lang", "smt", "--tlimit=60000"])
                        .kill_on_drop(true),
                )?;
                let mut compiler = CedarSymCompiler::new(solver)?;
                let result = timeout(
                    TIME_LIMIT,
                    compiler.check_disjoint_with_counterexample_opt(
                        &tested_symbolic,
                        &prohibited_symbolic,
                    ),
                )
                .await;
                let _ = compiler.solver_mut().clean_up().await;
                Ok::<_, Box<dyn Error>>(result??)
            }
            .await;
            let label = format!("{name}/{obligation}");
            match result {
                Ok(None) => {
                    println!("{label}: UNSAT");
                    passed &= !drop_lock;
                }
                Ok(Some(witness)) => {
                    println!("{label}: SAT {}", witness.request);
                    for policies in [&prohibited, tested] {
                        let response = Authorizer::new().is_authorized(
                            &witness.request,
                            policies,
                            &witness.entities,
                        );
                        assert_eq!(response.diagnostics().errors().count(), 0);
                        assert_eq!(response.decision(), Decision::Allow);
                    }
                    let level = match witness.request.context().and_then(|c| c.get("level")) {
                        Some(EvalResult::Long(2)) => Level::A2,
                        Some(EvalResult::Long(3)) => Level::A3,
                        _ => return Err("witness is outside the A2/A3 domain".into()),
                    };
                    let (candidate, decision) = fixture.replay(&policy, level);
                    println!(
                        "{label}: replay {} {candidate:?}, gate {} {}",
                        level.as_str(),
                        decision["autonomy"],
                        decision["outcome"]
                    );
                    passed &= drop_lock && decision["autonomy"] == "A3";
                    if obligation == "full-policy" {
                        passed &= candidate == Decision::Allow;
                    }
                }
                Err(error) => {
                    eprintln!("{label}: unresolved: {error}");
                    passed = false;
                }
            }
        }
    }
    if passed {
        Ok(())
    } else {
        Err("an obligation or replay had an unexpected or unresolved result".into())
    }
}
