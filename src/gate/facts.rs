//! Declare the types of map facts and admit one target snapshot against them.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use cedar_policy::{Context, Entities, EntityUid, Request, Schema};
use serde_json::{Map, Value, json};

use crate::{
    estate::snapshot::{Asset, ResolvedTarget},
    formats::{identifier, is_asset_field},
};

const ASSET_FIELDS: &[(&str, FactType)] = &[
    ("kind", FactType::String),
    ("spec", FactType::String),
    ("id", FactType::String),
    ("type", FactType::String),
    ("owner", FactType::String),
    ("address", FactType::Ip),
    ("criticality", FactType::Long),
    ("depends_on", FactType::StringSet),
    ("dependents", FactType::StringSet),
    ("reachable_by", FactType::StringSet),
    ("tags", FactType::StringSet),
    ("shared_writable", FactType::Bool),
    ("source", FactType::String),
    ("confirmed", FactType::String),
    ("fresh_for", FactType::String),
];

const DERIVED_FIELDS: &[(&str, FactType)] = &[
    ("dependent_count", FactType::Long),
    ("writers", FactType::StringSet),
    ("agent_writers_sharing_a_credential", FactType::Long),
    ("admin_reachable_within_two_steps", FactType::Bool),
];

/// Declared types for named and derived facts. IP values arrive as strings.
/// Lists arrive as arrays and are used as sets in Cedar.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FactType {
    Bool,
    Long,
    String,
    Ip,
    StringSet,
    Set(Box<FactType>),
}

impl FactType {
    fn cedar_type(&self) -> Value {
        match self {
            Self::Bool => json!({"type": "Boolean"}),
            Self::Long => json!({"type": "Long"}),
            Self::String => json!({"type": "String"}),
            Self::Ip => json!({"type": "Extension", "name": "ipaddr"}),
            Self::StringSet => json!({"type": "Set", "element": {"type": "String"}}),
            Self::Set(element) => json!({"type": "Set", "element": element.cedar_type()}),
        }
    }

    fn encode(&self, value: &Value) -> Option<Value> {
        match self {
            Self::Bool => value.as_bool().map(Value::from),
            Self::Long => value.as_i64().map(Value::from),
            Self::String => value.as_str().map(Value::from),
            Self::Ip => {
                let text = value.as_str()?;
                // Cedar checks whether the extension argument is a valid IP or block.
                Some(json!({"__extn": {"fn": "ip", "arg": text}}))
            }
            Self::StringSet => Self::Set(Box::new(Self::String)).encode(value),
            Self::Set(element) => value
                .as_array()?
                .iter()
                .map(|item| element.encode(item))
                .collect::<Option<Vec<_>>>()
                .map(Value::Array),
        }
    }
}

#[derive(Debug)]
pub struct FactSchema {
    pub(super) cedar: Schema,
    named: BTreeMap<String, FactType>,
}

#[derive(Debug)]
pub struct FactError(pub(super) String);

impl fmt::Display for FactError {
    fn fmt(&self, message: &mut fmt::Formatter<'_>) -> fmt::Result {
        message.write_str(&self.0)
    }
}

impl std::error::Error for FactError {}

/// A fully validated target for the condition evaluator. Private fields keep
/// callers from evaluating rules against an unvalidated or altered snapshot.
#[derive(Debug)]
pub struct FactSnapshot<'schema> {
    pub(super) schema: &'schema FactSchema,
    pub(super) entities: Entities,
    pub(super) stale: BTreeSet<String>,
}

impl FactSchema {
    /// Build an estate-wide schema independent of what any one asset holds.
    pub fn new<N: Into<String>>(
        declarations: impl IntoIterator<Item = (N, FactType)>,
    ) -> Result<Self, FactError> {
        let mut named = BTreeMap::new();
        for (name, kind) in declarations {
            let name = name.into();
            if !identifier(&name) {
                return Err(FactError(format!("invalid fact name {name:?}")));
            }
            if is_asset_field(&name) || named.insert(name.clone(), kind).is_some() {
                return Err(FactError(format!(
                    "duplicate or reserved fact name {name:?}"
                )));
            }
        }
        for (name, kind) in DERIVED_FIELDS {
            let declared = named.entry((*name).into()).or_insert_with(|| kind.clone());
            if declared != kind {
                return Err(FactError(format!(
                    "incorrect type for derived fact {name:?}"
                )));
            }
        }
        let mut attributes = Map::new();
        for (name, kind) in ASSET_FIELDS
            .iter()
            .map(|(name, kind)| (*name, kind))
            .chain(named.iter().map(|(name, kind)| (name.as_str(), kind)))
        {
            let mut attribute = kind.cedar_type();
            attribute["required"] = false.into();
            attributes.insert(name.into(), attribute);
        }
        // The A.5 collection is metadata. Conditions read typed values by
        // name. The opaque JSON value in each metadata record preserves its
        // contents even when two named facts have different Cedar types.
        attributes.insert(
            "facts".into(),
            json!({"type": "Set", "required": false, "element": {
                "type": "Record", "attributes": {
                    "name": {"type": "String"},
                    "value": {"type": "String"},
                    "source": {"type": "String"},
                    "confirmed": {"type": "String"},
                    "fresh_for": {"type": "String"}
                }
            }}),
        );
        let policy_context = json!({
            "level": {"type": "Long"},
            "band": {"type": "Long"},
            "strength": {"type": "Long"},
            "action_type": {"type": "String"},
            "reach_known": {"type": "Boolean"},
            "reached_limits": {"type": "Set", "element": {"type": "String"}}
        });
        #[cfg(feature = "l4")]
        let policy_context = {
            let mut policy_context = policy_context;
            policy_context["origin"] = json!({"type": "String", "required": false});
            policy_context
        };
        #[cfg(feature = "l5")]
        let policy_context = {
            let mut policy_context = policy_context;
            policy_context["lowest_confidence"] = json!({"type": "Long", "required": false});
            policy_context
        };
        #[cfg(feature = "l6")]
        let policy_context = {
            let mut policy_context = policy_context;
            crate::later::l6::add_context_schema(&mut policy_context);
            policy_context
        };
        #[cfg(feature = "l12")]
        let policy_context = {
            let mut policy_context = policy_context;
            policy_context["cited_finding_classes"] = json!({
                "type": "Set", "element": {"type": "String"}, "required": false
            });
            policy_context
        };
        let cedar = Schema::from_json_value(json!({"": {
            "entityTypes": {
                "Agent": {},
                "Asset": {"shape": {"type": "Record", "attributes": attributes}}
            },
            "actions": {
                "evaluate": {"appliesTo": {
                    "principalTypes": ["Agent"],
                    "resourceTypes": ["Asset"],
                    "context": {"type": "Record", "attributes": {"level": {"type": "Long"}}}
                }},
                "policy": {"appliesTo": {
                    "principalTypes": ["Agent"],
                    "resourceTypes": ["Asset"],
                    "context": {"type": "Record", "attributes": policy_context}
                }}
            }
        }}))
        .map_err(|error| FactError(error.to_string()))?;
        Ok(Self { cedar, named })
    }

    pub(super) fn declares(&self, name: &str) -> bool {
        is_asset_field(name) || self.named.contains_key(name)
    }

    /// Admit a resolved target, including checked, fresh graph facts.
    pub fn snapshot(&self, target: ResolvedTarget<'_>) -> Result<FactSnapshot<'_>, FactError> {
        if let ResolvedTarget::Registered(asset) = target {
            return self.registered(asset);
        }
        let mut attributes = Map::new();
        for (name, kind) in ASSET_FIELDS {
            if let Some(value) = target.attribute(name) {
                attributes.insert(name.to_string(), encode(name, kind, &value)?);
            }
        }
        Ok(FactSnapshot {
            schema: self,
            entities: self.entities(&attributes)?,
            stale: BTreeSet::new(),
        })
    }

    fn registered(&self, asset: Asset<'_>) -> Result<FactSnapshot<'_>, FactError> {
        if let Some(error) = asset.validation_error() {
            return Err(FactError(error.to_string()));
        }
        let record = asset.record();
        let mut attributes = Map::new();
        let mut stale = BTreeSet::new();
        let target = ResolvedTarget::Registered(asset);
        for (name, kind) in ASSET_FIELDS {
            if *name == "shared_writable" && asset.has_write_inventory() {
                asset
                    .write_grants_checked()
                    .map_err(|error| FactError(error.to_string()))?;
                if let Some(value) = target.attribute(name) {
                    attributes.insert((*name).into(), encode(name, kind, &value)?);
                }
                continue;
            }
            if !record[*name].is_null() {
                attributes.insert(name.to_string(), encode(name, kind, &record[*name])?);
                if !asset.is_fresh() {
                    stale.insert(name.to_string());
                }
            }
        }
        let facts = record["facts"].as_array().expect("validated facts list");
        for fact in facts {
            let name = fact["name"].as_str().expect("validated fact name");
            let kind = self
                .named
                .get(name)
                .ok_or_else(|| FactError(format!("undeclared fact {name:?}")))?;
            if DERIVED_FIELDS.iter().any(|(derived, _)| *derived == name) {
                continue;
            }
            attributes.insert(name.into(), encode(name, kind, &fact["value"])?);
            if !asset.fact_is_fresh(fact) {
                stale.insert(name.into());
            }
        }
        for (name, kind) in DERIVED_FIELDS {
            let value = if *name == "dependent_count" {
                asset
                    .dependent_count_checked()
                    .map_err(|error| FactError(error.to_string()))?
                    .map(Value::from)
            } else {
                target.attribute(name).map(Cow::into_owned)
            };
            if let Some(value) = value {
                attributes.insert((*name).into(), encode(name, kind, &value)?);
            }
        }
        let metadata = facts
            .iter()
            .map(|fact| {
                let mut record = fact.clone();
                record["value"] = fact["value"].to_string().into();
                record
            })
            .collect();
        attributes.insert("facts".into(), Value::Array(metadata));
        if !asset.is_fresh() {
            stale.insert("facts".into());
        }

        // Validate the complete record, including expired values. Then omit
        // stale attributes so Cedar's has operator can test presence alone.
        let entities = self.entities(&attributes)?;
        let entities = if stale.is_empty() {
            entities
        } else {
            attributes.retain(|name, _| !stale.contains(name));
            self.entities(&attributes)?
        };
        Ok(FactSnapshot {
            schema: self,
            entities,
            stale,
        })
    }

    fn entities(&self, attributes: &Map<String, Value>) -> Result<Entities, FactError> {
        let data = json!([
            {"uid": {"type": "Agent", "id": "condition"}, "attrs": {}, "parents": []},
            {"uid": {"type": "Asset", "id": "condition"}, "attrs": attributes, "parents": []}
        ]);
        Entities::from_json_value(data, Some(&self.cedar))
            .map_err(|error| FactError(error.to_string()))
    }

    pub(super) fn request(&self, level: i64) -> Result<Request, FactError> {
        self.request_with_context(
            "condition",
            r#"Action::"evaluate""#,
            json!({"level": level}),
        )
    }

    pub(super) fn policy_request(
        &self,
        requester: &str,
        values: Value,
    ) -> Result<Request, FactError> {
        self.request_with_context(requester, r#"Action::"policy""#, values)
    }

    fn request_with_context(
        &self,
        requester: &str,
        action: &str,
        values: Value,
    ) -> Result<Request, FactError> {
        let action: EntityUid = action.parse().expect("built-in action");
        let context = Context::from_json_value(values, Some((&self.cedar, &action)))
            .map_err(|error| FactError(error.to_string()))?;
        Request::new(
            EntityUid::from_type_name_and_id(
                "Agent".parse().expect("requester entity type"),
                requester.parse().expect("Cedar entity ID"),
            ),
            action,
            r#"Asset::"condition""#.parse().expect("condition asset"),
            context,
            Some(&self.cedar),
        )
        .map_err(|error| FactError(error.to_string()))
    }
}

impl FactSnapshot<'_> {
    pub(crate) fn entities(&self) -> &Entities {
        &self.entities
    }
}

fn encode(name: &str, kind: &FactType, value: &Value) -> Result<Value, FactError> {
    kind.encode(value)
        .ok_or_else(|| FactError(format!("fact {name:?} does not conform to {kind:?}")))
}
