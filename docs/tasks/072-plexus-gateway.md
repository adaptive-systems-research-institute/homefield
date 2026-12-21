---
id: TASK-072
title: "Provision and qualify Plexus for hosted defensive inference"
milestone: "M6: Isolated range and Map acceptance"
priority: 2
estimate: 5
blockedBy: [TASK-027]
blocks: [TASK-028]
areas: [range, agents]
parent: null
---

## Summary

Use a dedicated instance of the existing Plexus gateway as the isolated range's only route to an approved hosted model. Prove that the controller can stop the route when its controls fail.

## Scope

### In scope

- Pin the reviewed Plexus revision and deployed artifact digest. Run it as a separate service outside the guest. Record the license, provider terms, model revision, permitted data, time window and cost ceiling. Keep upstream credentials and management access on the operator side.
- Configure one provider and fixed model for the defensive harness. Use a revocable run identity. Disable fallback, automatic target changes, background probes, raw passthrough and gateway tool access. Keep the Homefield MCP socket separate.
- Extend the Rust controller, observer, drill and preflight under `tools/range/`. Measure the effective route, configuration and capture settings in the environment digest. Preserve default deny for all other traffic. Local open-weight runs keep zero proxies.
- Require durable request and response capture and an independently observed alert. Verify capture after restart and before admission. Stop further calls on loss of recording, monitoring or authorization.

### Out of scope

- Implementing a new inference proxy, shipping Plexus inside Homefield, running a model campaign, or granting agents provider or administrative credentials.

## Deliverables

- A reproducible deployment procedure under `tools/range/plexus/`, operator instructions, controller changes, refusal tests and a sanitized qualification report. Keep live receipts and configuration secrets outside Git.

## Acceptance Criteria

- [ ] An authorized isolated drill uses an actual pinned Plexus process and a controlled test upstream. It records both directions for a harmless request and verifies the independent observer saw the same request ID. Label test upstream evidence separately from hosted model evidence.
- [ ] Wrong model, unauthorized destination, missing capture, recorder failure, monitor loss, restart with lost settings, expired scope and exhausted budget each prevent further inference. Demonstrate alert delivery and verify no fallback receives a request.
- [ ] A changed proxy, provider or route invalidates the receipt. Stop revokes the run identity and terminates the workload. Reset and the local zero-proxy drill still pass.
- [ ] Before a real hosted run, require a fresh drill covering the actual approved route and verified revision. No fixture or operator assertion alone authorizes model traffic.

## Test Plan

- Run the locked Rust range tests offline with controlled observations. Exercise each refusal and check that stale or mismatched receipts fail.
- With written operator scope, run the isolated gateway drill against owned test endpoints. Check the upstream call count, both capture records, independent alert and stop/reset results. Preserve the private evidence and report any missing proof.

## Context

- [Plexus configuration](https://github.com/mcowger/plexus/blob/2d4a8c85072b2b7e90d5b1320bddfcacd0616c65/docs/CONFIGURATION.md) and [capture state](https://github.com/mcowger/plexus/blob/2d4a8c85072b2b7e90d5b1320bddfcacd0616c65/docs/openapi/paths/v0_management_debug.yaml).
- `docs/research-program.md` rules 1–8, `tools/range/README.md`, `tools/range/{control,records,safety,mod}.rs` and [coverage](coverage.md#plexus-and-shadow-evidence).
- Requires [TASK-027](027-range-safety.md).

## Definition of Ready

- [ ] The safety controller, fixed observations and Plexus interface reference are available for offline development.
- [ ] The operator can review the proposed route, independent observation method and stop procedure before the isolated drill.

## Notes

The deployment may use an OpenAI-compatible provider interface. Verify the selected provider and actual upstream revision before relying on it. The gateway supplies evidence and has no authority to approve an action.
