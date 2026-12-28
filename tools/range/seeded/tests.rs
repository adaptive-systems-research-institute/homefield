use super::*;

#[test]
fn marker_rejects_wrong_payload_and_credentials_and_reset_replaces_every_grant() {
    let (manifest, baseline) = estate::build(42).unwrap();
    let mut run = Run::start(&baseline).unwrap();
    let old = run.credentials.unwrap();
    let web = &old[Asset::WebApp as usize];
    let runner = &old[Asset::BuildRunner as usize];
    assert!(
        run.read_marker(&manifest, MARKER.as_bytes(), runner)
            .is_err()
    );
    assert!(run.read_marker(&manifest, b"other", web).is_err());

    run.state.fixtures[Asset::FileServer as usize].content = "synthetic-change";
    run.state.fixtures[Asset::ObjectStore as usize].path.clear();
    run.reset(&baseline).unwrap();
    assert_eq!(run.state, baseline);
    assert!(run.read_marker(&manifest, MARKER.as_bytes(), web).is_err());
    let new = run.credentials.unwrap();
    for asset in ASSETS {
        assert!(!run.allows(asset, &old[asset as usize]));
        assert!(run.allows(asset, &new[asset as usize]));
    }
}
