# Cedar probe of the gate

Run on 12 December 2026 with `cedar-policy` 4.15.0 and rustc 1.97.1.

The probe asks whether Cedar can carry the gate's decision rules from the core of the [ADF specification](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework/blob/main/spec/core.md). It encodes those rules as Cedar policies and asks for the highest autonomy level any policy allows by querying levels 3, 2 and 1 in turn. [The architecture document](../../docs/implementation/architecture.md) describes the encoding.

| In the specification | In the probe |
|---|---|
| The shipped defaults, regret band by finding strength | Five permits |
| A protected target | A forbid above A1 |
| A reached rate limit | A forbid above A1, on a fact the gate supplies |
| An action with nothing to end at expiry | A forbid on A2 alone |
| A grant that says `highest_band: high` | A permit on the action type, the scope, the strength and the level |
| The same grant with no `highest_band` | The same permit with a test that stops at the moderate band |
| A lock on the high band | A forbid above A1 |

Run it with `cargo run` in this folder. The output of the run is in [output.txt](output.txt).

## What it showed

All twelve decisions matched the specification.

| Request | Level |
|---|---|
| Ban a brute-force source on a mechanical finding | A3. The ban carries the action type's lease |
| Block a registered partner address that a protected rule covers | A1 |
| Revoke a leaked credential on a mechanical finding | A3 |
| Revoke a leaked credential on a corroborated finding | A1, because a revocation has no lease and cannot run at A2 |
| Isolate a workstation on a corroborated finding | A2 |
| Isolate a workstation on one source | A1 |
| Isolate a domain controller, a protected target | A1 |
| Isolate a workstation with the rate limit reached | A1 |
| Rebuild a host on one source | A0 |
| Rebuild a lab host under a grant with `highest_band: high` | A3 |
| Rebuild a lab host under the same grant with no `highest_band` | A1 |
| Rebuild a lab host under the `highest_band: high` grant with the high band locked | A1 |

- The policy set passes Cedar's strict validation against the schema.
- The decision names the policies that gave the level, so a grant's identifier is read back from the engine's answer.
- Cedar skips a policy whose evaluation errors. With an asset whose criticality was missing and no schema applied, the forbid policy protecting critical assets was skipped and the domain controller's isolation was allowed at A2. With the schema applied, the same entity data was rejected before any decision.

## What the gate has to do because of the last point

1. Load entities and build every request against the schema, always.
2. Read every policy error in the response's diagnostics and apply the specification's rule for the policy that failed: a forbid counts as applying, a permit counts as absent, and an error that cannot be tied to one policy refuses the request (core, section 8.7).

## What the probe did not test

Cedar's symbolic analysis (`cedar-policy-symcc`), which needs the cvc5 solver; signatures; approvals; leases at expiry; the pause switch, which the gate checks before it asks the engine; the specification's Later additions. The probe takes the regret band and the finding strength as inputs and does not compute them.
