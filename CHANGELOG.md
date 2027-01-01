# Changelog

Homefield uses [semantic versioning](https://semver.org/). Before 1.0, a minor version can change commands, formats and stored data.

## Unreleased

- Homefield implements version 0.2.0 of the ADF specification. Decisions do not change.
- When a decoy login is tried from an internal address, `homefield defend` ends the session that opened the decoy file and leaves the others open. Run `homefield up` again on an existing installation to review and sign the new policy.
- `sessions_ended` events name their action.
- Ending a session on a systemd host also ends what it started through `systemd-run --user`, unless the user has another login open.
- The `copy-fail-splice` shield loads on kernel 7.0 with BPF LSM enabled. The kernel refused it before, and `homefield shield` reported the failure.

## 0.1.0

The first release. It implements version 0.1.1 of the [Agentic Defensive Framework (ADF) specification](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework).

### Defend a Linux host

- `homefield up` shows the starting policy, asks once and signs it with your SSH key. It changes nothing on the host before the policy is signed. `homefield defend` follows the SSH log and acts.
- Five failed logins from one address in 10 minutes lead to a 10-minute block of all its traffic.
- One try of a planted decoy login blocks the address for 10 minutes. If the address is outside your network, its open SSH sessions end too. Sessions from an internal address stay open and are reported. `--internal` names networks of yours that use public addresses.
- `homefield shield` loads a reviewed eBPF program that stops Copy Fail (CVE-2026-31431), and checks with a harmless probe that it works. The shield lasts 24 hours.
- `homefield undo` lifts a block or removes a shield early, even during a pause.
- `up` protects the address you connect from, and `--keep` adds others. The defender does not act on addresses you keep or past its hourly limits. It reports those cases as held for a person.

### Decide what may happen

- A deterministic gate checks every action Homefield takes on its own against policy you signed. It compiles the policy to Cedar and uses no model and no network.
- Approvals are signed with your key, and the gate decides again with current policy and facts before it allows the action.
- `homefield pause` stops new actions at once. Lifting a pause takes a signed document.
- A signed, hash-chained ledger records every decision. `ledger-verify` checks it offline, and `ledger-export` writes A.9 or OCSF records.

### Know your systems

- Import an inventory file and check it against ten sample properties or your own signed ones.
- `homefield threat-graph` links public vulnerability, weakness and technique data, and shows what is being exploited.

### Connect agents

- A local MCP socket serves a reader role that reports findings and a planner role that asks for actions. Neither can act without the gate.
- Twelve optional Cargo features, `l1` to `l12`, add the specification's later items. All are off by default.

### Known limits

- You compile Homefield from source, and `homefield defend` runs in the foreground until you stop it.
- The defender reads SSH log files. It does not read the systemd journal and does not disable a stolen credential.
- A reboot removes a loaded shield. `homefield defend` loads it again when you next start it, for a new 24 hours.
- Ending an intruder's sessions has not been tested on a server that runs systemd.
- The packaged shields were tested with a harmless probe on Ubuntu kernels 5.15 and 6.8, not against the Copy Fail exploit itself and not on other distributions.

[What works today](docs/status.md) and the [host defender](docs/implementation/host-defender.md#limits) page list the rest.
