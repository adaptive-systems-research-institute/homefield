use std::fs;

use homefield::formats::{Kind, Problem, decode_signing_draft, parse_document, parse_document_as};

#[test]
fn published_l8_illustration_is_distinct_from_appendix_a2() {
    let later = fs::read_to_string(".adf-spec/spec/later.md").unwrap();
    let (_, l8) = later
        .split_once("## L8. Grants proposed by agents")
        .unwrap();
    let (_, example) = l8.split_once("```yaml\n").unwrap();
    let (example, _) = example.split_once("\n```").unwrap();
    let draft = decode_signing_draft(example).unwrap();
    let nested = draft["grant"].to_string();

    let grant_error = parse_document_as(&nested, Kind::Grant).unwrap_err();
    assert_eq!(grant_error.kind, Some(Kind::Grant));
    assert_eq!(grant_error.problem, Problem::Missing);
    assert!(matches!(
        grant_error.field.as_str(),
        "/state" | "/signatures"
    ));

    #[cfg(feature = "l8")]
    {
        assert_eq!(parse_document(example).unwrap().kind(), Kind::GrantProposal);
        let mut candidate = draft;
        candidate["grant"]["state"] = "proposed".into();
        candidate["grant"]["signatures"] = serde_json::json!([]);
        assert!(parse_document(&candidate.to_string()).is_ok());
        assert!(parse_document_as(&candidate["grant"].to_string(), Kind::Grant).is_ok());
    }

    #[cfg(not(feature = "l8"))]
    {
        let unsupported = parse_document(example).unwrap_err();
        assert_eq!(unsupported.problem, Problem::Unsupported);
        assert_eq!(unsupported.field, "/kind");
        let mut grant = draft["grant"].clone();
        grant["state"] = "proposed".into();
        grant["signatures"] = serde_json::json!([]);
        grant["grant_proposal"] = draft;
        let unreadable = parse_document_as(&grant.to_string(), Kind::Grant).unwrap_err();
        assert_eq!(unreadable.kind, Some(Kind::Grant));
        assert_eq!(unreadable.problem, Problem::Unsupported);
        assert_eq!(unreadable.field, "/grant_proposal");
    }
}
