use homefield::formats::{Problem, decode_signing_draft, parse_document};
use serde_json::json;

const EXAMPLE: &str = include_str!("vectors/later/l1/promotion.yaml");

#[test]
fn promotion_and_activation_follow_the_build_capability() {
    let example = decode_signing_draft(EXAMPLE).unwrap();
    let activation = json!({
        "kind":"evidence","spec":"adf/0.1","sequence":1,"previous":null,
        "event":"activated","decision":null,"recorded":"2026-12-14T14:31:07Z",
        "signature": test_signature(),
        "document":example,"statement":null
    });
    if cfg!(feature = "l1") {
        assert!(parse_document(EXAMPLE).unwrap().value()["supports"]["unlocked_version"].is_null());
        assert_eq!(
            parse_document(&activation.to_string()).unwrap().value(),
            &activation
        );
    } else {
        let error = parse_document(EXAMPLE).unwrap_err();
        assert_eq!(error.problem, Problem::Unsupported);
        assert_eq!(error.field, "/kind");
        assert!(parse_document(&activation.to_string()).is_err());
    }
}

fn test_signature() -> String {
    use ssh_key::{HashAlg, LineEnding, PrivateKey, private::Ed25519Keypair};
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    PrivateKey::new(Ed25519Keypair::from_seed(&seed).into(), "")
        .unwrap()
        .sign("adf", HashAlg::Sha512, b"schema test")
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
}

#[cfg(feature = "l1")]
#[test]
fn promotion_schema_rejects_unknown_fields_and_invalid_binding_shapes() {
    let mut example = parse_document(EXAMPLE).unwrap().value().clone();
    for (pointer, invalid) in [
        ("/supports/grants", json!(["duplicate", "duplicate"])),
        ("/supports/unlocked_version", json!("unlocked")),
        ("/threshold/agreement_percent", json!(101)),
        ("/checked_every", json!("0s")),
        ("/harness", json!(" ")),
    ] {
        let field = example.pointer_mut(pointer).unwrap();
        let saved = std::mem::replace(field, invalid);
        assert!(parse_document(&example.to_string()).is_err(), "{pointer}");
        *example.pointer_mut(pointer).unwrap() = saved;
    }
    example["model_vote"] = json!(true);
    assert_eq!(
        parse_document(&example.to_string()).unwrap_err().problem,
        Problem::Unsupported
    );
}
