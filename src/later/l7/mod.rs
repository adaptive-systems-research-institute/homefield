//! L7 authority and scope composition over the core policy snapshot.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    authority::{
        canonical::sha256,
        signatures::{SignatureError, SignerList, signatures_needed},
    },
    formats::{Document, Kind, Value},
};

pub(crate) struct Layers<'a>(BTreeMap<&'a str, &'a Document>);

impl<'a> Layers<'a> {
    pub(crate) fn new(documents: impl IntoIterator<Item = &'a Document>) -> Self {
        Self(
            documents
                .into_iter()
                .filter(|document| document.kind() == Kind::Layer)
                .map(|document| (id(document), document))
                .collect(),
        )
    }

    fn chain(&self, start: &'a Document) -> Result<Vec<&'a Document>, String> {
        let mut chain = vec![start];
        let mut seen = BTreeSet::from([id(start)]);
        let mut next = parent(start);
        while let Some(name) = next {
            if !seen.insert(name) {
                return Err(format!("cyclic layer parent chain at {name}"));
            }
            let layer = self
                .0
                .get(name)
                .ok_or_else(|| format!("unknown parent layer {name}"))?;
            chain.push(layer);
            next = parent(layer);
        }
        chain.reverse();
        Ok(chain)
    }

    pub(crate) fn authority(
        &self,
        document: &'a Document,
        signers: &SignerList,
        defaults: Option<&Document>,
    ) -> Result<(), String> {
        let chain = self.chain(document)?;
        let needed = signatures_needed(defaults).map_err(|error| error.to_string())?;
        let check = |parent: Option<&Document>| {
            let valid = signers
                .valid_signatures(document, parent.map(delegates))
                .map_err(|error| error.to_string())?
                .len();
            if valid < needed {
                return Err(SignatureError::BelowThreshold { valid, needed }.to_string());
            }
            Ok(())
        };
        check(chain.iter().rev().nth(1).copied())?;
        if let Some(previous) = self.0.get(id(document))
            && parent(previous) != parent(document)
        {
            let prior_chain = self.chain(previous)?;
            check(prior_chain.iter().rev().nth(1).copied())?;
        }
        for person in delegates(document) {
            if !person
                .as_str()
                .is_some_and(|person| signers.contains_person(person))
            {
                return Err(format!(
                    "layer signer {person} is absent from the organization key list"
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn grant_signatures(
        &self,
        grant: &'a Document,
        signers: &SignerList,
    ) -> Result<Signatures<'a>, String> {
        let root = signers
            .valid_rule_signatures(grant)
            .map_err(|error| error.to_string())?;
        let mut layers = BTreeMap::new();
        for (&name, &layer) in &self.0 {
            self.chain(layer)?;
            let valid = signers
                .valid_signatures(grant, Some(delegates(layer)))
                .map_err(|error| error.to_string())?;
            if !valid.is_empty() {
                layers.insert(name, valid);
            }
        }
        Ok(Signatures { root, layers })
    }

    /// Draft grants can be unsigned. Use every potentially delegated scope
    /// until admission establishes a single signing authority.
    pub(crate) fn shadow_scope(&self, grant: &Document) -> Result<Option<String>, String> {
        let names = &grant.value()["signers"];
        let scopes = self
            .0
            .iter()
            .filter(|(_, layer)| {
                delegates(layer)
                    .iter()
                    .any(|person| names.as_array().expect("grant signers").contains(person))
            })
            .map(|(name, _)| self.scope(name, Some(text(&grant.value()["scope"]))))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((!scopes.is_empty()).then(|| scopes.join(" && ")))
    }

    pub(crate) fn scope(&self, name: &str, extra: Option<&str>) -> Result<String, String> {
        let layer = self
            .0
            .get(name)
            .ok_or_else(|| format!("unknown layer {name}"))?;
        let scopes = self.chain(layer)?;
        Ok(scopes
            .iter()
            .map(|layer| text(&layer.value()["scope"]))
            .chain(extra)
            .map(|scope| format!("(\n{scope}\n)"))
            .collect::<Vec<_>>()
            .join(" && "))
    }
}

pub(crate) type Entries<'a> = BTreeMap<&'a str, &'a str>;

pub(crate) struct Signatures<'a> {
    root: Entries<'a>,
    layers: BTreeMap<&'a str, Entries<'a>>,
}

impl<'a> Signatures<'a> {
    pub(crate) fn valid(&self) -> Entries<'a> {
        let mut entries = self.root.clone();
        for layer in self.layers.values() {
            entries.extend(layer);
        }
        entries
    }

    pub(crate) fn select(&self, needed: usize) -> Result<GrantAuthority<'_, 'a>, String> {
        if self.root.len() >= needed {
            return Ok(GrantAuthority::Organization(&self.root));
        }
        let mut eligible = self
            .layers
            .iter()
            .filter(|(_, valid)| valid.len() >= needed);
        if let Some((&layer, valid)) = eligible.next() {
            if eligible.next().is_some() {
                return Err("grant signatures satisfy more than one layer quorum".into());
            }
            return Ok(GrantAuthority::Layer(layer, valid));
        }
        let valid = self
            .layers
            .values()
            .map(BTreeMap::len)
            .fold(self.root.len(), usize::max);
        Ok(GrantAuthority::Proposed { valid, needed })
    }
}

pub(crate) enum GrantAuthority<'a, 'doc> {
    Organization(&'a Entries<'doc>),
    Layer(&'doc str, &'a Entries<'doc>),
    Proposed { valid: usize, needed: usize },
}

impl<'doc> GrantAuthority<'_, 'doc> {
    pub(crate) fn require(self) -> Result<Option<&'doc str>, String> {
        match self {
            Self::Organization(_) => Ok(None),
            Self::Layer(id, _) => Ok(Some(id)),
            Self::Proposed { valid, needed } => {
                Err(SignatureError::BelowThreshold { valid, needed }.to_string())
            }
        }
    }
}

pub(crate) fn id(document: &Document) -> &str {
    text(&document.value()["id"])
}

fn parent(document: &Document) -> Option<&str> {
    document.value()["parent"].as_str()
}

fn delegates(document: &Document) -> &[Value] {
    document.value()["signers"]
        .as_array()
        .expect("validated layer signers")
}

pub(crate) fn lock_id(layer: &str, lock: &Value) -> String {
    let lock = text(&lock["id"]);
    // Length-prefix the layer ID to keep distinct pairs distinct.
    format!("layer-{}-{layer}-{lock}", layer.len())
}

pub(crate) fn protection_id(layer: &str, scope: &str) -> String {
    format!("protected:layer-{layer}-{}", sha256(scope.as_bytes()))
}

fn text(value: &Value) -> &str {
    value.as_str().expect("validated layer field")
}
