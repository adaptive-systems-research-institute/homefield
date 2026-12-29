//! A local threat graph built from public catalogs, in the spirit of BRON.
//!
//! It links an exploited vulnerability to its weakness, the attack patterns
//! that use that weakness, the techniques those patterns belong to and the
//! mitigations published for each technique. The graph is reference knowledge.
//! It observes nothing on the estate and gives no request any strength.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Vulnerability,
    Weakness,
    AttackPattern,
    Technique,
    Mitigation,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Node {
    pub kind: Kind,
    pub name: Option<String>,
    /// Present on vulnerabilities only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exploited: Option<Exploited>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Exploited {
    pub vendor: String,
    pub product: String,
    pub added: String,
    pub ransomware: bool,
    /// Links published with the entry, such as the upstream fix.
    pub references: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Source {
    pub name: String,
    pub sha256: String,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct ThreatGraph {
    pub sources: Vec<Source>,
    pub nodes: BTreeMap<String, Node>,
    /// Each entry leads one step from a vulnerability toward a mitigation.
    pub links: BTreeMap<String, BTreeSet<String>>,
}

impl ThreatGraph {
    /// Build from CISA KEV, CAPEC (STIX 2.1) and ATT&CK Enterprise (STIX 2.1).
    pub fn build(kev: &[u8], capec: &[u8], attack: &[u8]) -> io::Result<Self> {
        let mut graph = Self::default();
        let kev = graph.source("cisa-kev", kev)?;
        let capec = graph.source("capec", capec)?;
        let attack = graph.source("attack-enterprise", attack)?;
        graph.add_attack(list(&attack, "objects")?);
        graph.add_capec(list(&capec, "objects")?);
        graph.add_kev(list(&kev, "vulnerabilities")?)?;
        for kind in [
            Kind::Vulnerability,
            Kind::Weakness,
            Kind::AttackPattern,
            Kind::Technique,
            Kind::Mitigation,
        ] {
            if !graph.nodes.values().any(|node| node.kind == kind) {
                return Err(invalid(format!("the catalogs hold no {kind:?} record")));
            }
        }
        Ok(graph)
    }

    fn source(&mut self, name: &str, bytes: &[u8]) -> io::Result<Value> {
        let value = serde_json::from_slice(bytes)
            .map_err(|error| invalid(format!("{name} is not valid JSON: {error}")))?;
        let sha256 = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        self.sources.push(Source {
            name: name.into(),
            sha256,
        });
        Ok(value)
    }

    fn node(&mut self, id: &str, kind: Kind, name: Option<&str>) {
        self.nodes.insert(
            id.into(),
            Node {
                kind,
                name: name.map(Into::into),
                exploited: None,
            },
        );
    }

    fn link(&mut self, from: &str, to: &str) {
        self.links.entry(from.into()).or_default().insert(to.into());
    }

    fn add_attack(&mut self, objects: &[Value]) {
        let mut ids = BTreeMap::new();
        for object in objects.iter().filter(|object| current(object)) {
            let kind = match text(object, "type") {
                Some("attack-pattern") => Kind::Technique,
                Some("course-of-action") => Kind::Mitigation,
                _ => continue,
            };
            if let (Some(stix), Some(id)) = (
                text(object, "id"),
                references(object, "mitre-attack").next(),
            ) {
                self.node(id, kind, text(object, "name"));
                ids.insert(stix, id);
            }
        }
        for object in objects.iter().filter(|object| current(object)) {
            if text(object, "relationship_type") == Some("mitigates")
                && let Some(mitigation) = text(object, "source_ref").and_then(|id| ids.get(id))
                && let Some(technique) = text(object, "target_ref").and_then(|id| ids.get(id))
            {
                self.link(technique, mitigation);
            }
        }
    }

    fn add_capec(&mut self, objects: &[Value]) {
        for object in objects.iter().filter(|object| current(object)) {
            if text(object, "type") != Some("attack-pattern") {
                continue;
            }
            let Some(pattern) = references(object, "capec").next() else {
                continue;
            };
            self.node(pattern, Kind::AttackPattern, text(object, "name"));
            for weakness in references(object, "cwe") {
                self.node(weakness, Kind::Weakness, None);
                self.link(weakness, pattern);
            }
            for reference in references(object, "ATTACK") {
                let technique = format!("T{}", reference.trim_start_matches('T'));
                // CAPEC still names techniques that ATT&CK has withdrawn.
                if self.nodes.contains_key(&technique) {
                    self.link(pattern, &technique);
                }
            }
        }
    }

    fn add_kev(&mut self, entries: &[Value]) -> io::Result<()> {
        for entry in entries {
            let field =
                |key| text(entry, key).ok_or_else(|| invalid(format!("a KEV entry has no {key}")));
            let id = field("cveID")?;
            self.nodes.insert(
                id.into(),
                Node {
                    kind: Kind::Vulnerability,
                    name: Some(field("vulnerabilityName")?.into()),
                    exploited: Some(Exploited {
                        vendor: field("vendorProject")?.into(),
                        product: field("product")?.into(),
                        added: field("dateAdded")?.into(),
                        ransomware: text(entry, "knownRansomwareCampaignUse") == Some("Known"),
                        references: text(entry, "notes")
                            .unwrap_or_default()
                            .split([' ', ';'])
                            .filter(|word| word.starts_with("https://"))
                            .map(Into::into)
                            .collect(),
                    }),
                },
            );
            for weakness in entry["cwes"].as_array().into_iter().flatten() {
                if let Some(weakness) = weakness.as_str().filter(|id| id.starts_with("CWE-")) {
                    if !self.nodes.contains_key(weakness) {
                        self.node(weakness, Kind::Weakness, None);
                    }
                    self.link(id, weakness);
                }
            }
        }
        Ok(())
    }

    /// Follow every link from one vulnerability. Each result names the records
    /// that led to it. A path is a lead to investigate: a weakness is a broad
    /// class, so a linked technique may play no part in this vulnerability.
    pub fn explain(&self, vulnerability: &str) -> io::Result<Value> {
        let start = self
            .nodes
            .get(vulnerability)
            .filter(|node| node.kind == Kind::Vulnerability)
            .ok_or_else(|| {
                invalid(format!(
                    "{vulnerability} is not in the known exploited vulnerabilities in this graph"
                ))
            })?;
        let mut steps = BTreeMap::new();
        let mut reached = BTreeSet::from([vulnerability]);
        for (step, kind) in [
            ("weaknesses", Kind::Weakness),
            ("attack_patterns", Kind::AttackPattern),
            ("techniques", Kind::Technique),
            ("mitigations", Kind::Mitigation),
        ] {
            let mut found: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            for from in &reached {
                for to in self.links.get(*from).into_iter().flatten() {
                    found.entry(to).or_default().push(from);
                }
            }
            found.retain(|id, _| self.nodes.get(*id).is_some_and(|node| node.kind == kind));
            let rows: Vec<_> = found
                .iter()
                .map(|(id, via)| json!({"id": id, "name": self.nodes[*id].name, "via": via}))
                .collect();
            steps.insert(step, rows);
            reached = found.into_keys().collect();
        }
        Ok(json!({
            "id": vulnerability,
            "name": start.name,
            "exploited": start.exploited,
            "leads": steps,
        }))
    }

    /// List exploited vulnerabilities whose vendor or product contains the
    /// text, most recently listed first.
    pub fn exploited(&self, product: &str) -> Vec<Value> {
        let wanted = product.to_lowercase();
        let mut found: Vec<_> = self
            .nodes
            .iter()
            .filter_map(|(id, node)| Some((id, node, node.exploited.as_ref()?)))
            .filter(|(_, _, entry)| {
                format!("{} {}", entry.vendor, entry.product)
                    .to_lowercase()
                    .contains(&wanted)
            })
            .collect();
        found.sort_by(|a, b| (&b.2.added, b.0).cmp(&(&a.2.added, a.0)));
        found
            .into_iter()
            .map(|(id, node, entry)| json!({"id": id, "name": node.name, "exploited": entry}))
            .collect()
    }
}

fn current(object: &Value) -> bool {
    object["revoked"] != true
        && object["x_mitre_deprecated"] != true
        && object["x_capec_status"] != "Deprecated"
}

fn references<'a>(object: &'a Value, source: &'a str) -> impl Iterator<Item = &'a str> {
    object["external_references"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(move |reference| reference["source_name"] == source)
        .filter_map(|reference| text(reference, "external_id"))
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value[key].as_str()
}

fn list<'a>(value: &'a Value, key: &str) -> io::Result<&'a [Value]> {
    value[key]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| invalid(format!("a catalog has no {key} list")))
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
