//! Rebuild one owner-scoped host from a content-addressed image.

use std::io;

use serde_json::{Map, Value};

use crate::{
    authority::{broker::LocalEstate, canonical::sha256},
    formats::sha256_digest,
    ledger::ResultKind,
};

use super::{
    ActuationError, Adapter, Capability, Operation,
    dispatch::{Attempt, Effect},
};

const ADAPTER: &str = "host-image";
const SNAPSHOT: &str = "snapshot_digest";
const IMAGE: &str = "image_digest";
const VOLATILE: &str = "volatile_entries";

#[derive(Default)]
pub struct ImageChange<const UNDO: bool>;

pub type Rebuild = ImageChange<false>;
pub type ReapplySnapshot = ImageChange<true>;

impl<const UNDO: bool> Adapter for ImageChange<UNDO> {
    const ID: &'static str = ADAPTER;
    const ACTION_TYPE: &'static str = if UNDO {
        "reapply_host_snapshot"
    } else {
        "rebuild_host"
    };

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        capability.apply(operation)
    }
}

/// An owner registers a single host and a local image source. The target
/// must compare the current snapshot and replace it as one operation. The
/// exact bytes supplied by the issuer are installed without reopening the
/// source. A failed comparison or rejected image must leave the host intact.
pub trait ImageTarget {
    fn subject(&self) -> &str;
    fn read_image(&mut self, digest: &str) -> io::Result<Vec<u8>>;
    /// Return the observed number of volatile entries lost in the rebuild.
    fn replace_if_current(&mut self, snapshot: &str, image: &[u8]) -> io::Result<u64>;
}

pub struct ImageEstate<'a, T> {
    target: T,
    snapshot: &'a str,
    image: &'a str,
    original: Option<&'a str>,
}

impl<'a, T: ImageTarget> ImageEstate<'a, T> {
    pub fn rebuild(target: T, snapshot: &'a str, image: &'a str) -> Self {
        Self {
            target,
            snapshot,
            image,
            original: None,
        }
    }

    /// Register the retained snapshot for a separately authorized undo.
    pub fn rollback(target: T, original: &'a str, snapshot: &'a str, image: &'a str) -> Self {
        Self {
            original: Some(original),
            ..Self::rebuild(target, snapshot, image)
        }
    }
}

impl<T: ImageTarget> LocalEstate for ImageEstate<'_, T> {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        let (action, verb) = if self.original.is_some() {
            (ReapplySnapshot::ACTION_TYPE, "restore")
        } else {
            (Rebuild::ACTION_TYPE, "remediate")
        };
        operation.adapter == ADAPTER
            && operation.target.starts_with("host:")
            && operation.target == self.target.subject()
            && operation.action_type == action
            && operation.verb == verb
            && operation.arguments.as_object().is_some_and(|args| {
                args.len() == 2
                    && args.get(SNAPSHOT).and_then(Value::as_str) == Some(self.snapshot)
                    && args.get(IMAGE).and_then(Value::as_str) == Some(self.image)
            })
            && sha256_digest(self.snapshot)
            && sha256_digest(self.image)
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        if !self.accepts(attempt.operation) || attempt.undo_of != self.original {
            return Err(io::Error::other("operation outside registered image scope"));
        }
        let bytes = self.target.read_image(self.image)?;
        if sha256(&bytes) != self.image {
            return Err(io::Error::other("replacement image identity changed"));
        }
        let lost = self.target.replace_if_current(self.snapshot, &bytes)?;
        Ok(Effect {
            at: attempt.at,
            result: ResultKind::Applied,
            before: state(self.snapshot, lost),
            after: state(self.image, 0),
        })
    }
}

fn state(digest: &str, volatile: u64) -> Map<String, Value> {
    [
        (IMAGE.into(), Value::String(digest.into())),
        (VOLATILE.into(), Value::from(volatile)),
    ]
    .into_iter()
    .collect()
}
