//! Compile and evaluate signed B.1 conditions against admitted facts.

use cedar_policy::{
    EvalResult, EvaluationError, Expression, Policy, PolicySet, ValidationMode, ValidationWarning,
    Validator,
};
use miette::Diagnostic;
use serde_json::{Value, json};

use super::facts::{FactError, FactSchema, FactSnapshot};
use crate::formats::condition;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Level {
    A0 = 0,
    A1 = 1,
    A2 = 2,
    A3 = 3,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A0 => "A0",
            Self::A1 => "A1",
            Self::A2 => "A2",
            Self::A3 => "A3",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConditionUse {
    Grant {
        id: String,
    },
    Lock {
        id: String,
        ceiling: Level,
    },
    Protection {
        ceiling: Level,
    },
    Precondition,
    /// Both a property's selection and its per-asset check can be unverified.
    Property,
    Verification,
}

impl ConditionUse {
    fn ceiling(&self) -> Option<Level> {
        match self {
            Self::Lock { ceiling, .. } | Self::Protection { ceiling } => Some(*ceiling),
            _ => None,
        }
    }

    fn on_failure(&self) -> ConditionValue {
        match self {
            Self::Lock { .. } | Self::Protection { .. } => ConditionValue::True,
            Self::Grant { .. } | Self::Precondition => ConditionValue::False,
            Self::Property | Self::Verification => ConditionValue::Unverified,
        }
    }

    fn decision_error(&self, source: &str, failure: &ConditionFailure) -> Option<Value> {
        let error = failure.code();
        match self {
            Self::Grant { id } => Some(json!({"grant": id, "error": error})),
            Self::Lock { id, .. } => Some(json!({"lock": id, "error": error})),
            Self::Protection { .. } => Some(json!({"protected": source, "error": error})),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConditionValue {
    True,
    False,
    Unverified,
}

impl ConditionValue {
    /// The A.9 representation of an action verification result.
    pub fn verification_value(self) -> Value {
        match self {
            Self::True => Value::Bool(true),
            Self::False => Value::Bool(false),
            Self::Unverified => Value::String("unverifiable".into()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConditionFailure {
    MissingFact { name: String },
    StaleFact { name: String },
    Evaluation,
}

impl ConditionFailure {
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingFact { .. } => "missing_fact",
            Self::StaleFact { .. } => "stale_fact",
            Self::Evaluation => "evaluation",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConditionResult {
    pub value: ConditionValue,
    pub failure: Option<ConditionFailure>,
    pub decision_error: Option<Value>,
}

#[derive(Debug)]
pub struct CompiledCondition<'schema> {
    schema: &'schema FactSchema,
    usage: ConditionUse,
    source: String,
    expression: Expression,
    warnings: Vec<String>,
}

impl FactSchema {
    /// Validate the restricted syntax and strictly type-check against the
    /// declared schema. The executable condition retains the owner's source.
    pub fn compile(
        &self,
        source: &str,
        usage: ConditionUse,
    ) -> Result<CompiledCondition<'_>, String> {
        let execution_source = match usage.ceiling() {
            Some(level) => format!("context.level > {} && (\n{source}\n)", level as i64),
            None => source.to_owned(),
        };
        // Strict Cedar requires proof of presence for optional reads. Give
        // the validator that proof in a temporary policy. At runtime B.1
        // requires the original branches, including attempted absent reads.
        let policy = json!({
            "effect": "permit",
            "principal": {"op": "All"}, "action": {"op": "All"}, "resource": {"op": "All"},
            "conditions": [{"kind": "when", "body": self.validation_condition(source)?}]
        });
        let policy = Policy::from_json(None, policy).map_err(|error| error.to_string())?;
        let policies = PolicySet::from_policies([policy]).map_err(|error| error.to_string())?;
        let validation =
            Validator::new(self.cedar.clone()).validate(&policies, ValidationMode::Strict);
        if !validation.validation_passed() {
            return Err(validation
                .validation_errors()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n"));
        }
        let warnings = validation
            .validation_warnings()
            // The validation policy has a different truth value, so its
            // reachability warning does not describe the signed expression.
            .filter(|warning| !matches!(warning, ValidationWarning::ImpossiblePolicy(_)))
            .map(ToString::to_string)
            .collect();
        let expression = execution_source
            .parse::<Expression>()
            .map_err(|error| error.to_string())?;
        Ok(CompiledCondition {
            schema: self,
            usage,
            source: source.into(),
            expression,
            warnings,
        })
    }

    pub(super) fn validation_condition(&self, source: &str) -> Result<Value, String> {
        let (mut policy, attributes) = condition::analyze(source)?;
        for name in attributes.reads.union(&attributes.presence_tests) {
            if !self.declares(name) {
                return Err(format!("undeclared resource attribute {name:?}"));
            }
        }
        let mut body = policy["conditions"][0]["body"].take();
        check_both_branches(&mut body);
        for name in attributes.reads {
            body = json!({"&&": {
                "left": {"has": {"left": {"Var": "resource"}, "attr": name}},
                "right": body
            }});
        }
        Ok(body)
    }
}

// The strict validator can skip a branch it proves unreachable. Equality
// checks both operands, and negation requires each original operand to be
// boolean. This expression is used only for type-checking.
fn check_both_branches(expression: &mut Value) {
    if let Some(object) = expression.as_object_mut() {
        if let Some(mut operands) = object.remove("&&").or_else(|| object.remove("||")) {
            let mut left = operands["left"].take();
            let mut right = operands["right"].take();
            check_both_branches(&mut left);
            check_both_branches(&mut right);
            *expression = json!({"==": {
                "left": {"!": {"arg": left}},
                "right": {"!": {"arg": right}}
            }});
        } else {
            object.values_mut().for_each(check_both_branches);
        }
    } else if let Some(items) = expression.as_array_mut() {
        items.iter_mut().for_each(check_both_branches);
    }
}

impl CompiledCondition<'_> {
    /// Exact signed bytes as decoded by the formats layer.
    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn validation_warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn evaluate(
        &self,
        snapshot: &FactSnapshot<'_>,
        level: Level,
    ) -> Result<ConditionResult, FactError> {
        if !std::ptr::eq(self.schema, snapshot.schema) {
            return Err(FactError(
                "condition and facts use different schemas".into(),
            ));
        }
        let request = self.schema.request(level as i64)?;
        let result = cedar_policy::eval_expression(&request, &snapshot.entities, &self.expression);
        let value = match result {
            Ok(EvalResult::Bool(true)) => ConditionValue::True,
            Ok(EvalResult::Bool(false)) => ConditionValue::False,
            Ok(_) => return Ok(self.failed(ConditionFailure::Evaluation)),
            Err(error) => return Ok(self.failed(classify(&error, snapshot))),
        };
        Ok(ConditionResult {
            value,
            failure: None,
            decision_error: None,
        })
    }

    fn failed(&self, failure: ConditionFailure) -> ConditionResult {
        ConditionResult {
            value: self.usage.on_failure(),
            decision_error: self.usage.decision_error(&self.source, &failure),
            failure: Some(failure),
        }
    }
}

pub(super) fn classify(error: &EvaluationError, snapshot: &FactSnapshot<'_>) -> ConditionFailure {
    // Only the attempted read determines whether the missing attribute was stale.
    // A diagnostic source may return a snippet wider than its label.
    if let EvaluationError::EntityAttrDoesNotExist(error) = error
        && let Some(label) = error.labels().and_then(|mut labels| labels.next())
        && let Some(source) = error.source_code()
        && let Ok(span) = source.read_span(label.inner(), 0, 0)
        && let Some(start) = label.offset().checked_sub(span.span().offset())
        && let Some(token) = span
            .data()
            .get(start..)
            .and_then(|bytes| bytes.get(..label.len()))
        && let Ok(read) = std::str::from_utf8(token)
        && let Some(name) = condition::read_attribute(read)
    {
        return if snapshot.stale.contains(&name) {
            ConditionFailure::StaleFact { name }
        } else {
            ConditionFailure::MissingFact { name }
        };
    }
    ConditionFailure::Evaluation
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{estate::snapshot::ResolvedTarget, gate::facts::FactType};

    #[test]
    fn other_cedar_errors_keep_evaluation_attribution() {
        let schema = FactSchema::new([("past", FactType::Bool)]).unwrap();
        let snapshot = schema.snapshot(ResolvedTarget::Unknown).unwrap();
        let mut condition = schema
            .compile("true", ConditionUse::Protection { ceiling: Level::A1 })
            .unwrap();
        // Strict compilation rejects this invalid literal. Inject the
        // evaluator fault to exercise the defensive outcome mapping.
        condition.expression = r#"ip("invalid").isInRange(ip("10.0.0.0/8"))"#.parse().unwrap();
        let result = condition.evaluate(&snapshot, Level::A3).unwrap();
        assert_eq!(result.value, ConditionValue::True);
        assert_eq!(result.failure, Some(ConditionFailure::Evaluation));
        assert_eq!(
            result.decision_error,
            Some(json!({"protected": "true", "error": "evaluation"}))
        );
    }
}
