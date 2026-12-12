# Cedar probe of the gate

Run on 12 December 2026 with `cedar-policy` 4.15.0 and rustc 1.97.1.

The probe asks whether Cedar can carry the gate's decision rules from the [specification](../../spec/adf-spec.md). It encodes the shipped defaults (regret band by finding strength), a protected target, a budget, one signed grant and one lock as Cedar policies, and asks for the highest autonomy level any policy allows by querying levels 3, 2 and 1 in turn.

Run it with `cargo run` in this folder. The output of the run is in [output.txt](output.txt).

## What it showed

- All eight decisions matched the specification: a ban on a brute-force source ran at A3, isolating a workstation ran at A2 on a corroborated finding and A1 on one source, a protected target and a spent budget both dropped to A1, a high-regret action on one source got A0, a signed grant raised a rebuild to A3, and a lock brought the same request back to A1.
- The policy set passes Cedar's strict validation against the schema.
- A grant's lease travels as an annotation on its policy and is read back from the policy that decided.
- Cedar skips a policy whose evaluation errors. With an asset whose criticality was missing and no schema applied, the forbid policy protecting critical assets was skipped and the domain controller's isolation was allowed at A2. With the schema applied, the same entity data was rejected before any decision.

## What the gate has to do because of the last point

1. Load entities and build every request against the schema, always.
2. Treat any policy error in the response's diagnostics as a refusal.

## What the probe did not test

Cedar's symbolic analysis (`cedar-policy-symcc`), which needs the cvc5 solver; approvals; leases at expiry; conditions of time.
