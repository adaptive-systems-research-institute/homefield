use cedar_policy::Policy;
use serde_json::Value;

/// Validate B.1 syntax while keeping the signed expression intact. The gate's
/// schema determines the types of resource attributes at compilation time.
pub(super) fn validate(source: &str) -> Result<(), String> {
    let policy = Policy::parse(
        None,
        format!("permit(principal, action, resource) when {{\n{source}\n}};"),
    )
    .map_err(|error| format!("invalid Cedar condition: {error}"))?;
    let est = policy.to_json().map_err(|error| error.to_string())?;
    let clauses = est["conditions"].as_array().expect("Cedar EST conditions");
    if let [clause] = clauses.as_slice()
        && clause["kind"] == "when"
        && allowed(&clause["body"], true)
    {
        return Ok(());
    }
    Err("expected a B.1 boolean condition over resource".into())
}

fn allowed(expression: &Value, boolean: bool) -> bool {
    let Some((operator, operand)) = expression
        .as_object()
        .and_then(|object| object.iter().next())
    else {
        return false;
    };
    let binary =
        |boolean| allowed(&operand["left"], boolean) && allowed(&operand["right"], boolean);
    match operator.as_str() {
        "Value" => operand.is_boolean() || !boolean && (operand.is_string() || operand.is_number()),
        "." => operand["left"]["Var"] == "resource",
        "has" => operand["left"]["Var"] == "resource" && operand["attr"].is_string(),
        "like" => allowed(&operand["left"], false),
        "!" => allowed(&operand["arg"], true),
        "&&" | "||" => binary(true),
        "==" | "!=" | "<" | "<=" | ">" | ">=" | "contains" | "containsAll" | "containsAny" => {
            binary(false)
        }
        "Set" => {
            !boolean
                && operand
                    .as_array()
                    .is_some_and(|set| set.iter().all(|item| allowed(item, false)))
        }
        "neg" => !boolean && operand["arg"]["Value"].is_number(),
        "ip" => !boolean && allowed_call(operand, 1),
        "isInRange" => allowed_call(operand, 2),
        _ => false,
    }
}

fn allowed_call(operand: &Value, arity: usize) -> bool {
    operand
        .as_array()
        .is_some_and(|args| args.len() == arity && args.iter().all(|arg| allowed(arg, false)))
}
