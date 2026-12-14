---
id: TASK-040
title: "Issue one short-lived credential for one approved effect"
milestone: "M8: Harden and approved execution"
priority: 2
estimate: 5
blockedBy: [TASK-038]
blocks: [TASK-042]
areas: [authority, actuation]
parent: null
---

## Summary

Provide a model-free broker and narrow adapter contract that a signed owner change must enable.

## Scope

### In scope

- Bind a capability to the allow decision, adapter, arguments, one operation and target. Its absolute expiration cannot exceed `valid_until`, even when issued late in the window. Acquire it just in time from an owner-controlled issuer without standing estate write credentials.
- Keep it inside the adapter for that attempt. Support expiry, explicit revocation, teardown and failure with safe redaction. Provide a local issuer implementation for a single estate.

### Out of scope

- Standing administrative credentials, a remote control API or handing raw tokens to agents.

## Deliverables

- `src/authority/broker.rs`, `src/actuation/` contract and a disposable issuer test.

## Acceptance Criteria

- [ ] Fresh install and shadow issue no action credentials. Require effective signed policy for the named action and a valid allow. Protect the ledger and rules from adapter access.
- [ ] A capability succeeds once on its bound action. Other targets, arguments, verbs and replay fail. At `valid_until` both issuance and use fail. Check the shipped five minutes and a shorter signed duration.
- [ ] No token reaches a prompt, MCP response, evidence record or repository. Loss of issuer access leaves the estate running.

## Test Plan

- Use two typed test adapters and two targets, issue just before validity ends and check equality at the boundary, revoke mid-run, simulate an issuer outage and inspect logs and handle cleanup.

## Context

- `.adf-spec/spec/core.md` §§4, 8.7, 10.4-10.7, 12.
- `docs/implementation/architecture.md` under Actuation and `docs/implementation/implementation-brief.md` acceptance 7 and 10.
- See [coverage](coverage.md#homefield-tests).
- Requires [TASK-038](038-prepare-fix.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] The test issuer exposes expiry and revocation without releasing a standing secret.

## Notes

A long action lease cannot extend an execution credential. Recheck actual rejection times against the original allow in the range.
