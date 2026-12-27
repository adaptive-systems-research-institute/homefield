//! Executable contracts from Appendix A catalog documents. The policy loader
//! verifies signatures, quorum and replacement links before calling this module.

mod sensing;

use std::collections::{BTreeMap, btree_map::Entry};

use crate::formats::{Document, FormatError, Kind, Problem, Value};

pub use sensing::{BoundFinding, Recheck, SensingChecks};

#[derive(Clone, Debug, Default)]
pub struct Catalog {
    actions: BTreeMap<String, ActionType>,
    classes: BTreeMap<String, Document>,
    properties: BTreeMap<String, Document>,
}

impl Catalog {
    #[cfg(feature = "l9")]
    pub(crate) fn can_close(&self, action: &Value, class: &Value) -> bool {
        use crate::later::l9::CLOSE;

        let lists = |value: &Value| {
            value["closes"]
                .as_array()
                .is_some_and(|classes| classes.contains(class))
        };
        let locked = |value: &Value| matches!(value["lock"].as_str(), Some("A0" | "A1"));
        (action["closes"].is_null() || lists(action))
            && ((lists(action) && locked(action))
                || !self.actions.values().any(|entry| {
                    let value = entry.document().value();
                    value["verb"] == CLOSE && locked(value) && lists(value)
                }))
    }

    /// Build a catalog from a policy snapshot whose documents have been authenticated.
    pub fn from_authenticated(
        documents: impl IntoIterator<Item = Document>,
    ) -> Result<Self, FormatError> {
        let catalog = Self::from_policy_projection(documents)?;
        catalog.validate_relationships()?;
        Ok(catalog)
    }

    /// Index the effective documents already admitted by the policy loader.
    /// A projection can omit catalog entries outside the evaluated snapshot.
    pub(crate) fn from_policy_projection(
        documents: impl IntoIterator<Item = Document>,
    ) -> Result<Self, FormatError> {
        let mut catalog = Self::default();
        for document in documents {
            catalog.insert(document, false)?;
        }
        Ok(catalog)
    }

    /// Activate one verified document. A failed validation leaves the active
    /// snapshot in force, including when a referenced type or class changes.
    pub fn activate_authenticated(&mut self, document: Document) -> Result<(), FormatError> {
        let mut candidate = self.clone();
        candidate.insert(document, true)?;
        candidate.validate_relationships()?;
        *self = candidate;
        Ok(())
    }

    pub fn action(&self, id: &str) -> Option<&ActionType> {
        self.actions.get(id)
    }

    pub(crate) fn properties(&self) -> impl Iterator<Item = (&str, &Document)> {
        self.properties
            .iter()
            .map(|(id, property)| (id.as_str(), property))
    }

    pub(crate) fn property(&self, id: &str) -> Option<&Document> {
        self.properties.get(id)
    }

    fn insert(&mut self, document: Document, replace: bool) -> Result<(), FormatError> {
        let kind = document.kind();
        let id = || {
            document.value()["id"]
                .as_str()
                .expect("validated ID")
                .to_owned()
        };
        match kind {
            Kind::ActionType => insert(
                self.actions.entry(id()),
                ActionType(document),
                kind,
                replace,
            ),
            Kind::FindingClass => insert(self.classes.entry(id()), document, kind, replace),
            Kind::Property => insert(self.properties.entry(id()), document, kind, replace),
            _ => Err(invalid(kind, "/kind", "expected a catalog document")),
        }
    }

    pub(crate) fn validate_relationships(&self) -> Result<(), FormatError> {
        for (id, action) in &self.actions {
            let value = action.0.value();
            if let Some(undo) = value["reversibility"]["undo"].as_str() {
                let inverse =
                    self.validate_action_reference(id, value, undo, "/reversibility/undo")?;
                #[cfg(feature = "l9")]
                if crate::later::l9::is_disposition(&value["verb"])
                    && value["lease"] != "none"
                    && inverse.document().value()["verb"] != crate::later::l9::REMOVE
                {
                    return Err(invalid(
                        Kind::ActionType,
                        "/reversibility/undo",
                        "expected the disposition inverse",
                    ));
                }
                if value["changes_state"] == true && inverse.0.value()["changes_state"] == false {
                    return Err(invalid(
                        Kind::ActionType,
                        "/reversibility/undo",
                        format!("{undo} must change state to undo {id}"),
                    ));
                }
            } else if value["changes_state"] == true
                && value["lease"] != "none"
                && value["reversibility"]["persistence"] == "until_undone"
            {
                return Err(invalid(
                    Kind::ActionType,
                    "/reversibility/undo",
                    format!("{id} requires an undo at lease expiry"),
                ));
            }
            if let Some(fallback) = value["fallback"].as_str() {
                self.validate_action_reference(id, value, fallback, "/fallback")?;
            }
            for class in value["no_value_for"]
                .as_array()
                .expect("validated class IDs")
            {
                let class = class.as_str().expect("validated class ID");
                if !self.classes.contains_key(class) {
                    return Err(invalid(
                        Kind::ActionType,
                        "/no_value_for",
                        format!("{id} names unknown finding class {class}"),
                    ));
                }
            }
            #[cfg(feature = "l9")]
            for class in value["closes"].as_array().into_iter().flatten() {
                if !self
                    .classes
                    .contains_key(class.as_str().expect("validated class ID"))
                {
                    return Err(invalid(
                        Kind::ActionType,
                        "/closes",
                        format!("{id} names unknown finding class {class}"),
                    ));
                }
            }
        }
        for (id, property) in &self.properties {
            let class = property.value()["finding_class"]
                .as_str()
                .expect("validated class ID");
            if !self
                .classes
                .get(class)
                .is_some_and(|class| admits_subject(class, "property"))
            {
                return Err(invalid(
                    Kind::Property,
                    "/finding_class",
                    format!("{id} requires a known class admitting property subjects: {class}"),
                ));
            }
        }
        Ok(())
    }

    fn validate_action_reference(
        &self,
        id: &str,
        action: &Value,
        reference: &str,
        field: &str,
    ) -> Result<&ActionType, FormatError> {
        let error = |reason| {
            invalid(
                Kind::ActionType,
                field,
                format!("{id} references {reference}: {reason}"),
            )
        };
        let referenced = self
            .action(reference)
            .ok_or_else(|| error("unknown action type"))?;
        let other = referenced.0.value();
        if other["target"] != action["target"] {
            return Err(error("target type differs"));
        }
        for (name, declared_type) in other["arguments"]
            .as_object()
            .expect("validated argument declarations")
        {
            if action["arguments"].get(name) != Some(declared_type) {
                return Err(invalid(
                    Kind::ActionType,
                    field,
                    format!(
                        "{id} must declare {reference}'s argument {name} with type {declared_type}"
                    ),
                ));
            }
        }
        Ok(referenced)
    }
}

fn insert<T>(
    entry: Entry<'_, String, T>,
    value: T,
    kind: Kind,
    replace: bool,
) -> Result<(), FormatError> {
    if let Entry::Occupied(ref existing) = entry
        && !replace
    {
        return Err(invalid(
            kind,
            "/id",
            format!("duplicate catalog ID {}", existing.key()),
        ));
    }
    entry.insert_entry(value);
    Ok(())
}

#[derive(Clone, Debug)]
pub struct ActionType(Document);

impl ActionType {
    /// Read a single verified declaration. Catalog activation also checks its
    /// references to other action types and finding classes.
    pub fn from_authenticated(document: Document) -> Result<Self, FormatError> {
        if document.kind() != Kind::ActionType {
            return Err(invalid(document.kind(), "/kind", "expected an action type"));
        }
        Ok(Self(document))
    }

    /// The complete A.1 declaration, including its signed and descriptive fields.
    pub fn document(&self) -> &Document {
        &self.0
    }

    pub fn validate_request(&self, request: &Document) -> Result<(), FormatError> {
        request.validate_request_against(&self.0)
    }

    /// Core §8.3 uses the declaration to rule out A2 for a write.
    pub fn has_nothing_to_end(&self) -> bool {
        let action = self.0.value();
        action["changes_state"] == true
            && (action["lease"] == "none" || action["reversibility"]["restore"] == "none")
    }

    /// Improve the declared restore using fresh facts for the resolved target.
    /// The lookup yields `None` for missing, stale or unreadable facts.
    /// The gate applies the tested-on downgrade after preparation.
    pub fn prepared_restore<'a>(
        &self,
        mut fresh_fact: impl FnMut(&str) -> Option<&'a Value>,
    ) -> Restore {
        let value = self.0.value();
        let declared = Restore::from_value(&value["reversibility"]["restore"]);
        value["preparation"]
            .as_array()
            .expect("validated preparations")
            .iter()
            .filter_map(|entry| {
                let name = entry["confirmed_by"].as_str().expect("validated fact name");
                (fresh_fact(name).and_then(Value::as_bool) == Some(true))
                    .then(|| Restore::from_value(&entry["restore"]))
            })
            .fold(declared, Restore::max)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Restore {
    None,
    Partial,
    Exact,
}

impl Restore {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Partial => "partial",
            Self::Exact => "exact",
        }
    }

    fn from_value(value: &Value) -> Self {
        match value.as_str().expect("validated restore") {
            "none" => Self::None,
            "partial" => Self::Partial,
            "exact" => Self::Exact,
            _ => unreachable!("validated restore"),
        }
    }
}

fn admits_subject(class: &Document, prefix: &str) -> bool {
    class.value()["subject"]
        .as_array()
        .expect("validated subject prefixes")
        .iter()
        .any(|subject| subject == prefix)
}

fn invalid(kind: Kind, field: &str, message: impl Into<String>) -> FormatError {
    FormatError::new(Some(kind), field, Problem::Invalid, message)
}
