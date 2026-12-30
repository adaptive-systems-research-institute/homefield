# What works today

This page describes version 0.1.0. It separates what the installed program does from what exists only as library code under test.

## In the installed program

| Capability | What it does | Limits |
|---|---|---|
| Estate map | Imports an inventory file and keeps each dated revision | You supply the file. Homefield does not discover assets or query any system |
| Property checks | `check` evaluates ten sample properties, or the ones you sign, and reports each asset as passing, violated or unverified | Runs when you call it. No installed service repeats it |
| Gate | `decide` grades a request and returns allow, ask for approval, advise or refuse. It uses no model and no network | Only the host defender carries out what the gate allows |
| Approvals | Shows a request for review, takes an answer signed with your key and evaluates the request again | Notices are read with a command. None are sent |
| Policy changes | Activates signed defaults, action types, properties and grants. Pauses everything, and lifts a pause with a signed document | Signing is a separate OpenSSH step |
| Execution | Rechecks an allow, spends it once, verifies the result, and undoes the action when its lease ends | Only the host defender uses it on a real system |
| Ledger | Signs and chains every decision, verifies the chain offline and exports it as A.9 or OCSF records | An independent copy or saved head is needed to detect a missing end |
| Host defender | `up`, `defend`, `shield` and `undo` protect one Linux host. It reads the SSH log, blocks addresses that guess passwords for 10 minutes, and ends the sessions of an outside address that tries a decoy login. On request, `shield` loads a reviewed eBPF program against Copy Fail (CVE-2026-31431) for 24 hours. See [host defender](implementation/host-defender.md) | Linux only. Reads log files, not the systemd journal. Does not disable a stolen credential, and does not carry out a held action after an approval |
| Threat graph | `threat-graph` links public vulnerability, weakness and technique data, and shows what is being exploited and where it is fixed. See [threat graph](implementation/threat-graph.md) | You supply the downloaded sources. It is a lookup, and the gate does not use it |
| Agents | Serves reader and planner roles on a local MCP socket, with prompts for both in [`agents/`](../agents/README.md) | You run the agents in your own MCP harness |

`homefield inspect` reports the profile `Map`, default mode `shadow` and an empty `actuators` list. It does not show the host defender yet.

One optional feature also acts. With [`l9`](features.md), `disposition-execute` closes, suppresses or allow-lists findings. It changes Homefield's own finding records and nothing on your systems.

## Tested, but not connected to anything real

This code is in the library and has tests. No command in the installed program reaches it, except where noted above. Each action goes through an estate interface (`LocalEstate`) whose only implementations for these actions are test fixtures.

| Capability | Code | Tests |
|---|---|---|
| Collect telemetry from exported files and detect a shared writable store | [`src/sensing`](../src/sensing/) | [`tests/fixtures/sensing`](../tests/fixtures/sensing/) |
| Prepare a one-setting configuration repair and its undo | [`src/harden`](../src/harden/) | [`tests/range/harden`](../tests/range/harden/) |
| Isolate and release a host | [`src/actuation/host.rs`](../src/actuation/host.rs) | [`tests/range/hold`](../tests/range/hold/) |
| Revoke a credential and check that it stays revoked | [`src/actuation/adapters/eviction.rs`](../src/actuation/adapters/eviction.rs) | [`tests/range/respond`](../tests/range/respond/) |
| Rebuild a host from an image and roll it back | [`src/actuation/restore.rs`](../src/actuation/restore.rs) | [`tests/range/restore`](../tests/range/restore/) |
| Place and remove a decoy (`l11`) | [`src/later/l11`](../src/later/l11/) | [`tests/range/decoy`](../tests/range/decoy/) |

Some of these tests need the isolated range and are marked `#[ignore]`, so a normal `cargo test` skips them.

## Missing

- Sensors that collect from a real network, identity provider or cloud account, or from a host beyond its SSH log.
- Actuators that change a network firewall, identity provider or cloud account, or a host beyond address blocks, SSH sessions and kernel shields.
- A service that runs checks and agents continuously. The host defender runs in the foreground.
- Packaged builds. Installing means compiling from source.

## Conformance

Homefield implements ADF 0.2.0. It meets the specification's Map profile. On one Linux host it can also carry out these action types: `block_ip`, `end_sessions`, `end_decoy_session` and `load_shield`, with `unblock_ip` and `remove_shield` as undo. It cannot carry out an approved action there yet, and ending sessions cannot be undone.

The specification lists cases that have no published vector. For the host defender, `src/defend/tests.rs` covers a failed signature, a direct undo during a pause and an effect that a restart removed.

CI runs these on every pull request and on `develop`:

- all 49 published decision vectors and the 11 core known answers, with every optional feature off;
- the same decisions again in 26 feature configurations: none, each feature alone, all twelve, and all but each one;
- the twelfth known answer, for tool definitions, in builds with `l10`.

The specification publishes no vectors for the twelve optional features. Homefield tests those with its own cases.
