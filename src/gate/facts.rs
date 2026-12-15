//! Declare the types of map facts and admit one target snapshot against them.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::IpAddr,
};

use cedar_policy::{Context, Entities, Request, Schema};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};

use crate::formats::{Document, Kind, identifier, is_asset_field};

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
        let cedar = Schema::from_json_value(json!({"": {
            "entityTypes": {
                "Agent": {},
                "Asset": {"shape": {"type": "Record", "attributes": attributes}}
            },
            "actions": {"evaluate": {"appliesTo": {
                "principalTypes": ["Agent"],
                "resourceTypes": ["Asset"],
                "context": {"type": "Record", "attributes": {"level": {"type": "Long"}}}
            }}}
        }}))
        .map_err(|error| FactError(error.to_string()))?;
        Ok(Self { cedar, named })
    }

    pub(super) fn declares(&self, name: &str) -> bool {
        is_asset_field(name) || self.named.contains_key(name)
    }

    /// Admit an A.5 asset parsed by the formats layer. The intake layer already
    /// rejects duplicate and reserved names, including in expired entries.
    pub fn snapshot(
        &self,
        asset: &Document,
        now: DateTime<Utc>,
    ) -> Result<FactSnapshot<'_>, FactError> {
        if asset.kind() != Kind::Asset {
            return Err(FactError("expected an A.5 asset document".into()));
        }
        let asset = asset.value();
        let mut attributes = Map::new();
        let mut stale = BTreeSet::new();
        let asset_stale = expired(asset, now);
        for (name, kind) in ASSET_FIELDS {
            if !asset[*name].is_null() {
                attributes.insert(name.to_string(), encode(name, kind, &asset[*name])?);
                if asset_stale {
                    stale.insert(name.to_string());
                }
            }
        }
        let facts = asset["facts"].as_array().expect("validated facts list");
        for fact in facts {
            let name = fact["name"].as_str().expect("validated fact name");
            let kind = self
                .named
                .get(name)
                .ok_or_else(|| FactError(format!("undeclared fact {name:?}")))?;
            attributes.insert(name.into(), encode(name, kind, &fact["value"])?);
            if expired(fact, now) {
                stale.insert(name.into());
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
        if asset_stale {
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

    /// An unresolved target still has an entity, with no facts.
    pub fn unresolved(&self) -> Result<FactSnapshot<'_>, FactError> {
        self.synthetic(Map::new())
    }

    /// B.1 attributes for an address that the map does not associate with an asset.
    pub fn unregistered_address(&self, address: IpAddr) -> Result<FactSnapshot<'_>, FactError> {
        self.synthetic(Map::from_iter([
            ("type".into(), json!("ip_address")),
            (
                "address".into(),
                encode("address", &FactType::Ip, &json!(address.to_string()))?,
            ),
            ("criticality".into(), json!(0)),
            ("tags".into(), json!([])),
        ]))
    }

    fn synthetic(&self, attributes: Map<String, Value>) -> Result<FactSnapshot<'_>, FactError> {
        Ok(FactSnapshot {
            schema: self,
            entities: self.entities(&attributes)?,
            stale: BTreeSet::new(),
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
        let action = r#"Action::"evaluate""#.parse().expect("evaluation action");
        let context =
            Context::from_json_value(json!({"level": level}), Some((&self.cedar, &action)))
                .map_err(|error| FactError(error.to_string()))?;
        Request::new(
            r#"Agent::"condition""#.parse().expect("condition agent"),
            action,
            r#"Asset::"condition""#.parse().expect("condition asset"),
            context,
            Some(&self.cedar),
        )
        .map_err(|error| FactError(error.to_string()))
    }
}

fn encode(name: &str, kind: &FactType, value: &Value) -> Result<Value, FactError> {
    kind.encode(value)
        .ok_or_else(|| FactError(format!("fact {name:?} does not conform to {kind:?}")))
}

fn expired(record: &Value, now: DateTime<Utc>) -> bool {
    let timestamp = record["confirmed"]
        .as_str()
        .expect("validated confirmation time");
    let confirmed = DateTime::parse_from_rfc3339(timestamp).expect("validated confirmation time");
    let duration = record["fresh_for"]
        .as_str()
        .expect("validated freshness duration");
    let (amount, unit) = duration.split_at(duration.len() - 1);
    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => unreachable!("validated freshness unit"),
    };
    let limit = amount
        .parse::<u64>()
        .unwrap_or(u64::MAX)
        .saturating_mul(multiplier);
    let age = now.signed_duration_since(confirmed);
    u64::try_from(age.num_seconds())
        .is_ok_and(|seconds| seconds > limit || (seconds == limit && age.subsec_nanos() > 0))
}
