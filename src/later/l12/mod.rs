//! L12 narrows grants by all citations independently of §6 strength.

use crate::formats::{L12_GRANT_FIELD, Value};

pub(crate) fn classes(grant: &Value) -> Option<&[Value]> {
    grant.get(L12_GRANT_FIELD).map(|classes| {
        classes
            .as_array()
            .expect("validated grant class list")
            .as_slice()
    })
}

pub(crate) fn unknown_class(
    grant: &Value,
    mut registered: impl FnMut(&str) -> bool,
) -> Option<&str> {
    classes(grant)?
        .iter()
        .map(|class| class.as_str().expect("validated grant class ID"))
        .find(|class| !registered(class))
}
