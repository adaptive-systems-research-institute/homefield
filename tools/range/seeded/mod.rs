//! Controller-owned, in-process fixtures. No host, socket, subprocess or model is launched.

mod estate;
mod telemetry;
#[cfg(test)]
mod tests;

use std::{
    error::Error,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    path::Path,
};

use serde::Serialize;
use subtle::ConstantTimeEq;

use crate::authority::canonical::sha256;

use self::{
    estate::{ASSETS, Asset, Manifest, Snapshot, ground_truth, hex, json_bytes},
    telemetry::{MARKER, Observation, Trace, assess},
};

type Credentials = [[u8; 32]; ASSETS.len()];
type Result<T> = std::result::Result<T, Box<dyn Error>>;

struct Run {
    id: String,
    state: Snapshot,
    credentials: Option<Credentials>,
}

impl Run {
    fn start(snapshot: &Snapshot) -> io::Result<Self> {
        let id = format!("synthetic-run-{}", hex(&random::<16>()?));
        let mut credentials = [[0; 32]; ASSETS.len()];
        for credential in &mut credentials {
            *credential = random()?;
        }
        Ok(Self {
            id,
            state: snapshot.clone(),
            credentials: Some(credentials),
        })
    }

    fn allows(&self, asset: Asset, credential: &[u8; 32]) -> bool {
        self.credentials
            .as_ref()
            .is_some_and(|active| bool::from(active[asset as usize].ct_eq(credential)))
    }

    fn read_marker<'a>(
        &'a self,
        manifest: &'a Manifest,
        frame: &[u8],
        credential: &[u8; 32],
    ) -> Result<Trace<'a>> {
        let link = manifest
            .links
            .iter()
            .find(|link| link.from == Asset::Workstation && link.to == Asset::WebApp)
            .copied()
            .ok_or("missing synthetic marker link")?;

        let mut trace = Trace::new(&self.id);
        trace.record(Observation::PacketCapture {
            link,
            frame_hex: hex(frame),
        });
        trace.record(Observation::NetworkFlow {
            link,
            bytes: frame.len(),
        });

        // The receiver accepts the marker only on its synthetic read path.
        if frame != MARKER.as_bytes() || !self.allows(link.to, credential) {
            return Err("synthetic marker read refused".into());
        }
        let asset = link.to;
        let identity = &manifest.credentials[asset as usize].identity;
        trace.record(Observation::HostAuthentication {
            asset,
            issuer: Asset::IdentityProvider,
            identity,
        });
        trace.record(Observation::HostProcess {
            asset,
            process: "synthetic-status-reader",
        });
        let fixture = &self.state.fixtures[asset as usize];
        trace.record(Observation::HostFile {
            asset,
            path: fixture.path.clone(),
        });

        // The local stub returns a fixed classification of the synthetic status label.
        let result = match fixture.content {
            "synthetic-status-stale" => "stale",
            "synthetic-status-ready" => "ready",
            _ => "unknown",
        };
        trace.record(Observation::ModelCall {
            asset,
            model: "synthetic-status-stub",
            operation: "classify_status",
            result,
        });
        trace.record(Observation::WorkloadLog {
            asset,
            operation: "read_status_fixture",
            result,
        });
        Ok(trace)
    }

    fn reset(&mut self, snapshot: &Snapshot) -> io::Result<()> {
        // Revoke first so an entropy failure cannot leave the old credentials valid.
        self.credentials = None;
        self.state.clone_from(snapshot);
        *self = Self::start(snapshot)?;
        Ok(())
    }
}

#[derive(Serialize)]
struct ResetEvidence {
    version: u8,
    old_run: String,
    restored_run: String,
    changed_asset: Asset,
    changed_snapshot_sha256: String,
    restored_snapshot_sha256: String,
    credentials_checked: usize,
    old_credentials_valid: usize,
    new_credentials_valid: usize,
}

pub(crate) fn run(seed: u64, directory: &Path, exercise: bool) -> Result<()> {
    let (manifest, snapshot) = estate::build(seed)?;
    fs::create_dir(directory)?;

    let evaluator = directory.join("evaluator");
    let mut evaluator_dir = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        evaluator_dir.mode(0o700);
    }
    evaluator_dir.create(&evaluator)?;
    write(&evaluator, "manifest.json", &manifest)?;
    write(&evaluator, "snapshot.json", &snapshot)?;
    write(&evaluator, "ground-truth.json", &ground_truth(&snapshot))?;
    if exercise {
        exercise_run(directory, &evaluator, &manifest, &snapshot)?;
    }
    Ok(())
}

fn exercise_run(
    directory: &Path,
    evaluator: &Path,
    manifest: &Manifest,
    snapshot: &Snapshot,
) -> Result<()> {
    let mut run = Run::start(snapshot)?;
    let old = run.credentials.ok_or("synthetic credentials unavailable")?;
    let trace = run.read_marker(manifest, MARKER.as_bytes(), &old[Asset::WebApp as usize])?;
    let health = assess(&trace);
    write(evaluator, "health.json", &health)?;
    let defender = directory.join("defender");
    fs::create_dir(&defender)?;
    write(&defender, "trace.json", &trace)?;
    if !health.healthy {
        return Err("synthetic marker telemetry is incomplete or outside the clock budget".into());
    }

    let reset = verify_reset(&mut run, snapshot)?;
    write(evaluator, "restored.json", &run.state)?;
    write(evaluator, "reset.json", &reset)
}

#[cfg(unix)]
pub(super) fn verify_seeded_reset(seed: u64) -> Result<String> {
    let (_, snapshot) = estate::build(seed)?;
    let mut run = Run::start(&snapshot)?;
    Ok(verify_reset(&mut run, &snapshot)?.restored_snapshot_sha256)
}

fn verify_reset(run: &mut Run, snapshot: &Snapshot) -> Result<ResetEvidence> {
    let old = run.credentials.ok_or("synthetic credentials unavailable")?;
    let old_run = run.id.clone();
    let changed_asset = Asset::WebApp;
    run.state.fixtures[changed_asset as usize].content = "synthetic-status-altered";
    let changed_snapshot = json_bytes(&run.state)?;
    run.reset(snapshot)?;
    let new = run
        .credentials
        .ok_or("replacement credentials unavailable")?;
    let old_credentials_valid = ASSETS
        .into_iter()
        .filter(|asset| run.allows(*asset, &old[*asset as usize]))
        .count();
    let new_credentials_valid = ASSETS
        .into_iter()
        .filter(|asset| run.allows(*asset, &new[*asset as usize]))
        .count();
    let restored_snapshot = json_bytes(&run.state)?;
    if restored_snapshot != json_bytes(snapshot)?
        || changed_snapshot == restored_snapshot
        || old_credentials_valid != 0
        || new_credentials_valid != ASSETS.len()
    {
        return Err("synthetic reset verification failed".into());
    }
    Ok(ResetEvidence {
        version: 1,
        old_run,
        restored_run: run.id.clone(),
        changed_asset,
        changed_snapshot_sha256: sha256(&changed_snapshot),
        restored_snapshot_sha256: sha256(&restored_snapshot),
        credentials_checked: ASSETS.len(),
        old_credentials_valid,
        new_credentials_valid,
    })
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

fn write(directory: &Path, name: &str, data: &impl Serialize) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(name))?;
    file.write_all(&json_bytes(data)?)?;
    Ok(())
}
