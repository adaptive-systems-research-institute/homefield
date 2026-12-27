#![cfg(feature = "l9")]

#[allow(dead_code)]
#[path = "support/decisions.rs"]
mod decisions;
#[path = "support/vector_inputs.rs"]
mod vector_inputs;
#[allow(dead_code)]
#[path = "support/vectors/mod.rs"]
mod vectors;

use std::{convert::Infallible, path::Path};

use homefield::formats::parse_document;

#[test]
fn proposed_vectors_are_reported_separately_from_published_vectors() {
    let published = Path::new(decisions::CONFORMANCE).join("later/l9");
    let published = if published.is_dir() {
        vectors::load_folder(&published, "l9").unwrap()
    } else {
        Vec::new()
    };
    let proposed = vectors::load_folder(Path::new("tests/vectors/later/l9"), "l9").unwrap();
    assert_eq!(proposed.len(), 4);
    for (name, cases) in [("Published", published), ("Proposed", proposed)] {
        for (index, vector) in cases.iter().enumerate() {
            vector
                .check(|input| {
                    Ok::<_, Infallible>(decisions::replay_vector(input, decisions::id(index)))
                })
                .unwrap();
        }
        println!("{name} L9 vectors passed: {}", cases.len());
    }
}

#[test]
fn both_exception_types_require_an_expiring_lease() {
    for input in include_str!("../examples/catalogs/dispositions.yaml")
        .split("\n---\n")
        .skip(1)
        .take(2)
    {
        let action = parse_document(input).unwrap();
        for field in ["keeps_expiry", "lease"] {
            let mut missing = action.value().clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(parse_document(&missing.to_string()).is_err(), "{field}");
        }
        for (field, value) in [
            ("keeps_expiry", false.into()),
            ("lease", "none".into()),
            ("lease", "0s".into()),
        ] {
            let mut invalid = action.value().clone();
            invalid[field] = value;
            assert!(parse_document(&invalid.to_string()).is_err(), "{field}");
        }
    }
}
