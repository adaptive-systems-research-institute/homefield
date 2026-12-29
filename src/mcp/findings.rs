use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

use serde_json::json;

use crate::{
    authority::canonical::sha256,
    formats::{Document, Kind, Value},
};

pub(crate) struct Findings(PathBuf);

pub(crate) struct Entry {
    pub(crate) document: Document,
    pub(crate) producer: String,
}

impl Findings {
    pub(crate) fn view(root: &Path, shadow: bool) -> Self {
        Self(root.join(if shadow {
            "shadow-findings"
        } else {
            "findings"
        }))
    }

    pub(crate) fn open(root: &Path, shadow: bool) -> io::Result<Self> {
        let store = Self::view(root, shadow);
        if !store.0.exists() {
            fs::create_dir(&store.0)?;
        }
        Ok(store)
    }

    pub(crate) fn submit(&self, finding: &Document, producer: &str) -> io::Result<()> {
        let id = finding.value()["id"].as_str().expect("finding ID");
        let mut pending = tempfile::NamedTempFile::new_in(&self.0)?;
        serde_json::to_writer(
            &mut pending,
            &json!({"finding": finding.value(), "producer": producer}),
        )?;
        pending.flush()?;
        pending.as_file().sync_all()?;
        if let Err(error) = pending.persist_noclobber(self.path(id))
            && (error.error.kind() != io::ErrorKind::AlreadyExists
                || !self
                    .read(id)
                    .is_some_and(|entry| entry.document == *finding && entry.producer == producer))
        {
            return Err(error.error);
        }
        File::open(&self.0)?.sync_all()
    }

    fn path(&self, id: &str) -> PathBuf {
        let hash = sha256(id.as_bytes());
        self.0.join(format!("{}.json", &hash[7..]))
    }

    pub(crate) fn read(&self, id: &str) -> Option<Entry> {
        let entry = read_file(&self.path(id))?;
        (entry.document.value()["id"] == id).then_some(entry)
    }

    pub(crate) fn cited(&self, request: &Value) -> BTreeMap<String, Entry> {
        request["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|id| Some((id.to_owned(), self.read(id)?)))
            .collect()
    }

    pub(crate) fn list(&self) -> io::Result<Vec<Entry>> {
        let mut entries = Vec::new();
        for path in fs::read_dir(&self.0)? {
            let path = path?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
                && let Some(entry) = read_file(&path)
                && let Some(id) = entry.document.value()["id"].as_str()
                && path == self.path(id)
            {
                entries.push(entry);
            }
        }
        entries.sort_by(|a, b| {
            a.document.value()["id"]
                .as_str()
                .cmp(&b.document.value()["id"].as_str())
        });
        Ok(entries)
    }
}

fn read_file(path: &Path) -> Option<Entry> {
    let mut stored: Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    let producer = stored["producer"].as_str()?.to_owned();
    let document = Document::from_value(stored["finding"].take(), Kind::Finding).ok()?;
    (document.value()["produced_by"] == producer).then_some(Entry { document, producer })
}
