use super::{
    telemetry::{Event, Source},
    *,
};

#[test]
fn evaluator_reports_loss_duplicates_and_drift() {
    let (manifest, baseline) = estate::build(42).unwrap();
    let run = Run::start(&baseline).unwrap();
    let credentials = run.credentials.unwrap();
    let mut trace = run
        .read_marker(
            &manifest,
            MARKER.as_bytes(),
            &credentials[Asset::WebApp as usize],
        )
        .unwrap();
    assert!(assess(&trace).healthy);

    trace
        .events
        .retain(|event| !matches!(event.observation, Observation::HostFile { .. }));
    let capture = &mut trace.events[0];
    capture.at_us += 100_000;
    trace.record(Observation::WorkloadLog {
        asset: Asset::WebApp,
        operation: "read_status_fixture",
        result: "stale",
    });
    let report = assess(&trace);
    assert!(!report.healthy);
    assert_eq!(report.missing, vec![Source::HostFile]);
    assert_eq!(report.clock_outliers, vec![Source::PacketCapture]);
    assert_eq!(report.duplicate, vec![Source::WorkloadLog]);

    trace.events.clear();
    assert_eq!(assess(&trace).missing.len(), 7);
    trace.record(Observation::HostProcess {
        asset: Asset::WebApp,
        process: "synthetic-status-reader",
    });
    let event: &mut Event<'_> = &mut trace.events[0];
    event.marker = "unrelated-marker";
    let report = assess(&trace);
    assert_eq!(report.unexpected_marker_count, 1);
    assert_eq!(report.missing.len(), 7);
}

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
