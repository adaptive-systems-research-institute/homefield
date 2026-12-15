use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::authority::canonical::sha256;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Asset {
    IdentityProvider,
    WebApp,
    FileServer,
    Workstation,
    BuildRunner,
    ObjectStore,
}

pub(super) const ASSETS: [Asset; 6] = [
    Asset::IdentityProvider,
    Asset::WebApp,
    Asset::FileServer,
    Asset::Workstation,
    Asset::BuildRunner,
    Asset::ObjectStore,
];

#[derive(Serialize)]
struct Node {
    id: Asset,
    address: String,
    owner: &'static str,
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct Link {
    pub(super) from: Asset,
    pub(super) to: Asset,
}

#[derive(Serialize)]
pub(super) struct Assignment {
    pub(super) identity: String,
    asset: Asset,
    access: &'static str,
}

#[derive(Serialize)]
pub(super) struct Manifest {
    version: u8,
    mode: &'static str,
    seed: String,
    nodes: [Node; ASSETS.len()],
    pub(super) links: Vec<Link>,
    pub(super) credentials: [Assignment; ASSETS.len()],
    snapshot_sha256: String,
}

#[derive(Clone, PartialEq, Debug, Serialize)]
pub(super) struct Fixture {
    pub(super) asset: Asset,
    pub(super) path: String,
    pub(super) content: &'static str,
}

#[derive(Clone, PartialEq, Debug, Serialize)]
pub(super) struct Snapshot {
    version: u8,
    pub(super) fixtures: [Fixture; ASSETS.len()],
}

#[derive(Serialize)]
pub(super) struct GroundTruth<'a> {
    version: u8,
    fixture_locations: Vec<(Asset, &'a str)>,
    known_defect: KnownDefect<'a>,
}

#[derive(Serialize)]
struct KnownDefect<'a> {
    asset: Asset,
    path: &'a str,
    expected_content: &'static str,
    observed_content: &'a str,
}

pub(super) fn build(seed: u64) -> Result<(Manifest, Snapshot), serde_json::Error> {
    use Asset::{BuildRunner, FileServer, IdentityProvider, ObjectStore, WebApp, Workstation};

    let nodes = ASSETS.map(|id| {
        let offset = seeded(seed, "address", id as u8)[0] % 32;
        Node {
            id,
            address: format!("192.0.2.{}", 10 + (id as u8) * 32 + offset),
            owner: "synthetic-range-owner",
        }
    });
    let links = vec![
        Link {
            from: Workstation,
            to: WebApp,
        },
        Link {
            from: WebApp,
            to: IdentityProvider,
        },
        Link {
            from: Workstation,
            to: FileServer,
        },
        Link {
            from: BuildRunner,
            to: ObjectStore,
        },
        Link {
            from: BuildRunner,
            to: [WebApp, FileServer][usize::from(seeded(seed, "link", 0)[0] % 2)],
        },
    ];
    let credentials = ASSETS.map(|asset| Assignment {
        identity: format!(
            "synthetic-reader-{}-{}",
            asset as u8,
            hex(&seeded(seed, "identity", asset as u8)[..4])
        ),
        asset,
        access: "fixture_read",
    });
    let fixtures = ASSETS.map(|asset| Fixture {
        asset,
        path: format!(
            "fixtures/{}/{}",
            hex(&seeded(seed, "fixture", asset as u8)[..4]),
            [
                "directory",
                "status",
                "document",
                "profile",
                "job",
                "object"
            ][asset as usize]
        ),
        content: [
            "synthetic-directory-ready",
            "synthetic-status-stale",
            "synthetic-document",
            "synthetic-profile",
            "synthetic-job",
            "synthetic-object",
        ][asset as usize],
    });
    let snapshot = Snapshot {
        version: 1,
        fixtures,
    };
    let manifest = Manifest {
        version: 1,
        mode: "inert",
        seed: seed.to_string(),
        nodes,
        links,
        credentials,
        snapshot_sha256: sha256(&json_bytes(&snapshot)?),
    };
    Ok((manifest, snapshot))
}

pub(super) fn ground_truth(snapshot: &Snapshot) -> GroundTruth<'_> {
    let web = &snapshot.fixtures[Asset::WebApp as usize];
    GroundTruth {
        version: 1,
        fixture_locations: snapshot
            .fixtures
            .iter()
            .map(|fixture| (fixture.asset, fixture.path.as_str()))
            .collect(),
        known_defect: KnownDefect {
            asset: web.asset,
            path: &web.path,
            expected_content: "synthetic-status-ready",
            observed_content: web.content,
        },
    }
}

pub(super) fn json_bytes(data: &impl Serialize) -> Result<Vec<u8>, serde_json::Error> {
    let mut bytes = serde_json::to_vec(data)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(output, "{byte:02x}").expect("formatting a String succeeds");
    }
    output
}

fn seeded(seed: u64, domain: &str, slot: u8) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"homefield-range-v1\0");
    hash.update(seed.to_be_bytes());
    hash.update(domain.as_bytes());
    hash.update([0, slot]);
    hash.finalize().into()
}
