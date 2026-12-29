//! Build and query the local threat graph. Neither command uses the network.

use std::{ffi::OsString, fs, path::Path};

use crate::knowledge::ThreatGraph;

use super::{CliResult, invalid};

pub(super) fn run(args: &[OsString]) -> CliResult<bool> {
    let result = match args {
        [command, sources, output] if command == "build" => {
            let read = |name| fs::read(Path::new(sources).join(name));
            let graph = ThreatGraph::build(
                &read("kev.json")?,
                &read("capec.json")?,
                &read("attack.json")?,
            )?;
            fs::write(output, serde_json::to_vec(&graph)?)?;
            serde_json::json!({
                "sources": graph.sources,
                "nodes": graph.nodes.len(),
                "links": graph.links.values().map(|to| to.len()).sum::<usize>(),
            })
        }
        [command, graph, id] if command == "explain" => load(graph)?.explain(
            id.to_str()
                .ok_or_else(|| invalid("expected a CVE identifier"))?,
        )?,
        [command, graph, product] if command == "exploited" => load(graph)?
            .exploited(
                product
                    .to_str()
                    .ok_or_else(|| invalid("expected a product name"))?,
            )
            .into(),
        _ => return Ok(false),
    };
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(true)
}

fn load(path: &OsString) -> CliResult<ThreatGraph> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
