# Read-only sensing permissions

Homefield reads exports from the isolated range. Assign an explicit source ID to each input and grant the Homefield process read access to the corresponding file. Keep the export directory under installer control and mount it read-only for that process. Range exporters publish complete files by atomic replacement. Run exporters under their own identities and keep their credentials out of Homefield.

| Input | Minimum Homefield access | Coverage and blind spots |
|---|---|---|
| Inventory | Read one complete format-1 estate observation | Hosts, services, identities, network access, code, stores, dependency edges, and automated workloads. Store write-access inventories contain local numeric credential labels. Missing or stale facts give unknowns. |
| Network | Read the configured flow metadata export | Observed asset and identity IDs. Packet bodies, connections outside the watched boundary, and attribution gaps stay outside the signal. |
| Hosts and identities | Read the configured process and authentication metadata exports | Observed host and identity IDs. Private keys, tokens, commands, and log text stay outside the exports. |
| Shared stores | Read configured artifact-use metadata exports | Assign coverage per store and feed. Coverage relies on the exporter observing the writer and reader of the same artifact version and that version still being present. Uninstrumented stores, ambiguous actors, and incomplete views leave gaps. |
| Derived telemetry | Read configured normalized exports | The inventory identifies the feeds each source depends on. Missing or stale ancestors prevent corroboration. |
| Replay | Read the synthetic stream, then read frames from memory | The supplied clock selects the latest frame at or before the poll. A null frame disconnects a feed. A replay records only the history its frames cover. |

The installer assigns files and watched subjects. Connectors have no source write operation and open only configured files for reading. A missing or rejected read appears immediately in source status and keeps the previous confirmation time. The estate continues to apply each record's original freshness limit. A telemetry source's record expires at the earlier of its topology confirmation deadline and the deadline calculated from its last accepted export. Known edges to a source survive an unavailable feed.

## Export contracts

Use the format-1 inventory documented in [the estate store](../../src/estate/store.rs). Include a source asset for every configured feed. Use `depends_on` for telemetry inputs. The collector uses the same A.5 parser, including its diagnostic for a fact-name collision.

A telemetry export contains `observed` (a UTC second), `events`, and optional `covered_stores`. Each event contains its own `observed` time, a SHA-256 `evidence` reference, and an `activity` variant. A file event identifies the store, writer, and reader. Evidence content stays with the exporter. Include a store in `covered_stores` only when the export has a complete view of current file events for that store. An empty event list with coverage is evidence that the checked behavior is absent from that view. An omitted store is unknown. Replay uses a list of frames with `at`, `source`, and `export`. See the [synthetic range stream](../../tests/fixtures/sensing/range-replay.yaml).

The owner can activate the [finding class proposal](../../src/sensing/shared-store-class.yaml) through [external signing](external-signing.md). The detector reports a shared writable store when fresh metadata shows one registered agent wrote an artifact version and a different registered agent read it. An authorized exchange with those observations also raises the finding. The finding carries a stable identifier for that exchange, the observed time, its telemetry sources, and the evidence hash. The gate rechecks the cited subject against a new observation for each pass. Only a holding check on a counted finding gives mechanical strength.
