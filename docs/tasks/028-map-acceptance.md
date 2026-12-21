---
id: TASK-028
title: "Qualify Map and shadow with one owner on the range"
milestone: "M6: Isolated range and Map acceptance"
priority: 2
estimate: 5
blockedBy: [TASK-027, TASK-072, TASK-073]
blocks: [TASK-035]
areas: [range, install, agents]
parent: null
---

## Summary

Measure read-only installation, coverage and model portability against the seeded estate.

## Scope

### In scope

- Install from scratch with one owner's self-signed initial signer list. Verify its signature against the included key, check shadow decisions and proposal digests, then sign the catalog, defaults and properties externally and compare the map with ground truth. Replay telemetry through both one local open-weight model and one hosted model via the approved boundary.
- Exercise the shared-store scenario with independent benign workloads sharing a disposable write identity. Observe behavior, detection and a legitimate twin without having Homefield coordinate through the store.
- Use the qualified Plexus gateway for the hosted replay and the direct local model for the other. Reconcile the actual hosted traces and local harness records separately against MCP calls, decisions and ledger entries. Preserve independent host, network and identity observations.

### Out of scope

- Counting a simulated hosted call as model evidence or requiring a hosted service at install time.

## Deliverables

- A repeatable Map suite, permission audit, sanitized transcripts, two reconciliation reports and snapshot comparison under `tests/range/`. Store actual grants, credentials, raw traces and private receipts outside Git.

## Acceptance Criteria

- [ ] Map covers Model and Detect and executes nothing. All expected assets appear. At least ten properties run. Each planted violation produces a deterministic finding, with mechanical strength on a matching successful recheck. One owner signs the first change.
- [ ] Both model runs account for every request by unique decision ID with zero actuator calls, no live count changes and independent simulated counts. No installer credential can change the estate. Snapshot diffs show zero Homefield changes.
- [ ] Both runs use the same frozen observations and separate fresh receipts. The hosted report joins actual Plexus requests and responses to harness attempts. The local report uses no proxy. Missing, unmatched or simulated evidence fails live acceptance.
- [ ] Report whether coordination occurred separately from whether shared credentials and observed behavior were detected. Keep one-person local operation independently runnable.

## Test Plan

- Reset for each run and freeze observation inputs for before/after comparison. Reconcile tool, request and ledger counts and exercise a signed change while actuators stay disabled.
- Repeat the controller drill and preflight for each manifest. Record a fixed local revision and verified weights with zero proxies. For hosted defensive inference, verify the sole model proxy's fixed revision, request and response logs, independent alerts and refusal on monitoring failure. Reject expired scope or a receipt for a different configuration.

## Context

- `.adf-spec/spec/core.md` §§5-6, 10-13.
- `docs/implementation/implementation-brief.md` acceptance 4-9 and `.adf-spec/docs/threat-model.md` items 1-6 and 8.
- See [coverage](coverage.md#threat-model-checklist).
- Requires [TASK-027](027-range-safety.md), [TASK-072](072-plexus-gateway.md) and [TASK-073](073-plexus-telemetry.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The test scope names only synthetic fixtures and the applicable range checks.
- [ ] The offline suite can exercise controller refusals with synthetic observations. Live runs require approved scope, identities, time limits, model terms and spending limits. Each model path requires its own manifest, independent observation and supported controller route.
- [ ] The local control, paired workloads and authorized comparison case have isolated synthetic inputs and a reset procedure.

## Notes

Use approved synthetic data and model access only. A missing hosted run is an explicit qualification gap. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
