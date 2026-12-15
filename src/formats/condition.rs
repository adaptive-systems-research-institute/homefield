use std::collections::BTreeSet;

use cedar_policy::Policy;
use serde_json::Value;

/// Validate B.1 syntax while keeping the signed expression intact. The gate's
/// schema determines the types of resource attributes at compilation time.
pub(super) fn validate(source: &str) -> Result<(), String> {
    analyze(source).map(|_| ())
}

#[derive(Default)]
pub(crate) struct Attributes {
    pub reads: BTreeSet<String>,
    pub presence_tests: BTreeSet<String>,
}

pub(crate) fn analyze(source: &str) -> Result<(Value, Attributes), String> {
    let est = parse(source)?;
    let mut attributes = Attributes::default();
    if allowed(body(&est)?, true, &mut attributes) {
        return Ok((est, attributes));
    }
    Err("expected a B.1 boolean condition over resource".into())
}

fn parse(source: &str) -> Result<Value, String> {
    let policy = Policy::parse(
        None,
        format!("permit(principal, action, resource) when {{\n{source}\n}};"),
    )
    .map_err(|error| format!("invalid Cedar condition: {error}"))?;
    policy.to_json().map_err(|error| error.to_string())
}

fn body(est: &Value) -> Result<&Value, String> {
    let clauses = est["conditions"].as_array().expect("Cedar EST conditions");
    if let [clause] = clauses.as_slice()
        && clause["kind"] == "when"
    {
        return Ok(&clause["body"]);
    }
    Err("expected exactly one B.1 condition".into())
}

pub(crate) fn read_attribute(source: &str) -> Option<String> {
    let est = parse(source).ok()?;
    let expression = body(&est).ok()?;
    resource_attribute(&expression["."]).map(str::to_owned)
}

fn resource_attribute(operand: &Value) -> Option<&str> {
    if operand["left"]["Var"] != "resource" {
        return None;
    }
    operand["attr"].as_str()
}

fn allowed(expression: &Value, boolean: bool, attributes: &mut Attributes) -> bool {
    let Some(object) = expression.as_object().filter(|object| object.len() == 1) else {
        return false;
    };
    let (operator, operand) = object.iter().next().expect("one Cedar operator");
    let mut binary = |boolean| {
        allowed(&operand["left"], boolean, attributes)
            && allowed(&operand["right"], boolean, attributes)
    };
    match operator.as_str() {
        "Value" => operand.is_boolean() || !boolean && (operand.is_string() || operand.is_number()),
        "." | "has" => {
            let Some(name) = resource_attribute(operand) else {
                return false;
            };
            let names = if operator == "." {
                &mut attributes.reads
            } else {
                &mut attributes.presence_tests
            };
            names.insert(name.to_owned());
            true
        }
        "like" => allowed(&operand["left"], false, attributes),
        "!" => allowed(&operand["arg"], true, attributes),
        "&&" | "||" => binary(true),
        "==" | "!=" | "<" | "<=" | ">" | ">=" | "contains" | "containsAll" | "containsAny" => {
            binary(false)
        }
        "Set" => {
            !boolean
                && operand
                    .as_array()
                    .is_some_and(|set| set.iter().all(|item| allowed(item, false, attributes)))
        }
        "neg" => !boolean && operand["arg"]["Value"].is_number(),
        "ip" => !boolean && allowed_call(operand, 1, attributes),
        "isInRange" => allowed_call(operand, 2, attributes),
        _ => false,
    }
}

fn allowed_call(operand: &Value, arity: usize, attributes: &mut Attributes) -> bool {
    operand.as_array().is_some_and(|args| {
        args.len() == arity && args.iter().all(|arg| allowed(arg, false, attributes))
    })
}
