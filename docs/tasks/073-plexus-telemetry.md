---
id: TASK-073
title: "Correlate Plexus telemetry with harness calls and Homefield decisions"
milestone: "M6: Isolated range and Map acceptance"
priority: 2
estimate: 5
blockedBy: [TASK-027]
blocks: [TASK-028]
areas: [range, measurement, ledger]
parent: null
---

## Summary

Build a Rust collector that reconciles real Plexus usage records and request and response traces with the harness, MCP calls and signed shadow evidence. Keep the resulting audit data separate from planner input.

## Scope

### In scope

- Read the pinned Plexus usage and debug interfaces on the observer side. Support pagination and bounded collection. Capture the requested alias, observed provider and model, status, timing, token counts, reported cost and the request ID. Preserve protected references to the request and response at the client and provider boundaries.
- Join by run ID, role, harness turn and attempt, Plexus request ID, MCP call ID and gate-issued decision ID where applicable. Use explicit harness correlation records. A turn can call the model repeatedly, emit several tool calls or produce no action request.
- Reconcile shadow decisions with the signed ledger and report counts and discrepancies separately. Use test-owned identifiers and redact sensitive fields before export. Preserve raw evidence only in the private observer store with bounded retention.

### Out of scope

- Modifying Plexus, changing the signed document formats, sending raw messages to planners, inferring authority from model output or collecting production traffic.

## Deliverables

- `tools/range/telemetry/` with a Rust adapter, correlation schema, fixtures, reconciliation tests and a sanitized report. Document the handoff from the independent observer to the evaluator.

## Acceptance Criteria

- [ ] A deterministic replay covers a reader finding, a planner preview and request, a retry, a failed call and a turn without tools. Count each actual inference attempt once. Each action request has one matching decision and ledger entry. Repeated identical requests remain distinct.
- [ ] Reject incomplete capture, duplicate or cross-run joins, ambiguous attribution, mismatched model revisions and missing ledger evidence. Distinguish absent usage or cost from zero. Reconcile streaming completion and interruption without double counting.
- [ ] The collector accepts operator-supplied Plexus records and exposes evidence gaps. Fixtures cannot certify a live run. The local model path uses direct harness evidence and requires no gateway.
- [ ] Canary secrets and untrusted event text stay out of reports, planner context and Git. Neither agent can read gateway administration or raw traces.

## Test Plan

- Use the pinned API shapes and a local test double with multiple pages. Shuffle records, duplicate an attempt, omit a response, reuse a request hash and introduce a clock offset. Verify deterministic correlation and explicit failure for missing or conflicting evidence.
- Exercise the adapter against a sanitized export from an approved Plexus drill when available. The Map acceptance task must reconcile fresh hosted traffic and local harness evidence on the same frozen observations.

## Context

- [Plexus usage API](https://github.com/mcowger/plexus/blob/2d4a8c85072b2b7e90d5b1320bddfcacd0616c65/docs/openapi/paths/v0_management_usage.yaml) and [trace schema](https://github.com/mcowger/plexus/blob/2d4a8c85072b2b7e90d5b1320bddfcacd0616c65/docs/openapi/components/schemas/DebugLog.yaml).
- `.adf-spec/spec/core.md` §§9–10 and A.9, `docs/implementation/mcp.md`, `agents/README.md`, `tools/range/seeded/telemetry.schema.json` and [coverage](coverage.md#plexus-and-shadow-evidence).
- Requires [TASK-027](027-range-safety.md).

## Definition of Ready

- [ ] The pinned usage and trace schemas, seeded run IDs and existing shadow evidence fields are available.
- [ ] Offline development uses original synthetic fixtures and requires no provider key, live endpoint or campaign.

## Notes

Model-call traces measure the inference path. Host, identity, network and shared-store observations establish what happened in the estate. Report these sources separately and link them through the run.
