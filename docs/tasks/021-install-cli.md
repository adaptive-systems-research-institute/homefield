---
id: TASK-021
title: "Install read-only and expose local owner commands"
milestone: "M5: Read-only installation and shadow agents"
priority: 2
estimate: 5
blockedBy: [TASK-020]
blocks: [TASK-024]
areas: [cli, install, authority]
parent: null
---

## Summary

Give one owner a reproducible first run and a local CLI for the services built so far.

## Scope

### In scope

- Install with one command using a supplied public key, read credentials only and all actuators disabled. Write the first A.10 list with the installer's public key for rules and approvals. Have the person sign externally and verify the signature against the key in the list itself before accepting it. Require one signature until defaults take effect. Start shadow with the catalog, defaults and editable properties as proposals. Support external signing of canonical bytes.
- Expose map, property check, decision, grant activation, pause/lift, inspection and ledger verification commands. Report profile, spec digest and supported additions.

### Out of scope

- HTTP, SDKs, standing estate write access and production deployment.

## Deliverables

- `src/cli/`, installer, one-person walkthrough and installation smoke tests.

## Acceptance Criteria

- [ ] With only the first signer list signed, a fresh install maps the estate, evaluates proposed checks, reports violations and records shadow decisions. No proposal can authorize an action. The owner signs the initial policy changes with that same key.
- [ ] The same owner can submit a request for a gate decision and verify its record. Every created credential fails write tests. Reinstall preserves trust and stops.
- [ ] Only the owner's signed policy changes can put action types and defaults in force. A grant cannot bypass installation or signature checks. No private owner key enters process inputs or persistent state.

## Test Plan

- Install twice on a disposable read-only fixture. Inspect permissions and stored material, sign externally, activate properties and verify the resulting ledger and disabled actuator inventory.
- Reject an unsigned first list and one signed by another key. Exercise successful one-key bootstrap followed by the first defaults setting a higher threshold for subsequent changes. Verify the complete default one-key path separately.

## Context

- `.adf-spec/spec/core.md` §§1, 8.6, 10, 12-13, A.10-A.11, B.4.
- `README.md` and `docs/implementation/implementation-brief.md` acceptance 7.
- See [coverage](coverage.md#specification-and-brief).
- Requires [TASK-020](020-property-pack.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The install environment starts without any existing trust root or write credential.

## Notes

Expose a shadow control now. The agent loop joins it in TASK-024. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
