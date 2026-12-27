# Cedar schema experiment for actuator descriptions

The Cedar MCP schema generator is useful for reviewing the shape of an actuator adapter's inputs. Keep it in offline tooling for comparing independently reviewed descriptions with signed catalog entries. Homefield's request schema and signed catalog remain the authority for admission. A generated Cedar request that validates establishes only that its projected fields fit the generated types.

This experiment uses one synthetic tool, one independently authored catalog entry, and a local Cedar schema stub. The existing Homefield test harness signs the fixture documents with deterministic test keys, verifies the signatures, and calls the production compiler and gate in process. The test keys come from the shared harness. The experiment starts no model, MCP service, actuator, or estate connection. Its results cover this fixture under ADF 0.1.1 at `e748909b4c01e3f993c0ad69c86b114f488f4870fcb38e99be75fd9e69f1d93d` (§§7.1, 8.7, 15 and Appendices A.1 and B.3). They are separate from core conformance and release qualification.

## Field comparison

| Sample field | Generated Cedar request | Signed catalog and Homefield Rust validation |
| --- | --- | --- |
| Tool name | `inspect_sample` becomes `Adapter::Action::"inspect_sample"` | The gate looks up the signed A.1 catalog entry using the request’s `action_type`. |
| `target` | Required `String` in the tool input. The stub's Cedar resource represents the MCP server. | The request carries a typed identifier with the action's exact `host:` prefix. Generation drops the pattern. |
| `arguments` | Required closed record. Each sampled argument is required in the baseline. | Every catalog-declared argument must be present. Extra arguments are refused. |
| `arguments.asset` | Required `String`. | Typed identifier of any valid prefix. The gate resolves it in the estate after step one. |
| `arguments.address` | Required `String`. | Canonical IPv4 or IPv6 with the `ip_address:` prefix. |
| `arguments.count` | Required signed 64-bit `Long`. | A nonnegative integer whose decimal value survives request canonicalization. Some values above Cedar's `Long` maximum pass step one. |
| `arguments.duration` | Required `String`. | ADF duration syntax. Generation drops the tool's custom format and pattern. |
| Optional `arguments.label` in a changed description | The changed record accepts an optional string. | There is no signed declaration for `label`. Homefield refuses the extra argument. |
| Description and MCP annotations | The hint and description mutation produces identical schema bytes. | The policy digest, compiled digest and catalog selection come from authenticated documents. |
| Request envelope | Projection supplies the action ID and the tool input. The stub supplies fixed caller and server types. | Homefield independently requires `kind`, `spec`, `action_type`, `target`, `arguments`, `findings`, `requested_by` and `requested`. |
| Action rules | The generator produces an action declaration. | The signed entry governs preconditions, verification, reversibility, effect, reach, lease, rate limit, fallback, failure behavior, disruption, and the A0 lock. |

The generator maps the four argument types in the sample to Cedar `String` or `Long` while preserving their baseline requiredness. The gate's contract validation also checks semantics from [the core documents schema](../../schemas/core/documents.schema.json) and [the Rust request validator](../../src/formats/mod.rs).

## Negative controls

The same requests enter the generated Cedar request validator and the Homefield gate. The test checks a specific expected result for each request and each schema variant. The paused fixture exposes step-one admission as A0 advice and verifies refusals occur before estate or findings reads.

- The baseline Cedar record accepts a wrong target prefix, untyped asset, wrong address prefix, noncanonical IPv6 address, invalid duration, negative count, and an absent Homefield timestamp. The gate refuses each. The gate admits `10000000000000000000`, above Cedar's integer range, and refuses `9007199254740993` and `9223372036854775808` because canonicalization changes their decimal values. Of those two refused counts, only `9007199254740993` fits Cedar's range.
- Making `count` optional or removing `duration` admits the corresponding omission in the generated record. Adding an optional `label` or declaring `count` as Boolean admits inputs the catalog refuses. A complete request with the original fields also fails against the removed or incompatible declaration.
- A missing target or argument record, a string count, an undeclared extra argument, and an unknown action fail in both paths. An ordinary request with count zero and either sampled canonical IP form passes against the baseline.
- Changing the tool target pattern to `^service:` produces the same schema. Adding permissive hints also leaves the schema unchanged. A separate unpaused replay admits the well-formed request and returns A0 advice under the signed lock, even though Cedar validates its shape.

## Reproduce

From the repository root:

```sh
cd experiments/cedar-tool-schema
cargo fetch --locked
cargo test --locked --offline
mkdir -p target
cargo run --quiet --locked --offline > target/generated-1.json
cargo run --quiet --locked --offline > target/generated-2.json
cmp target/generated-1.json target/generated-2.json
shasum -a 256 target/generated-1.json target/generated-2.json
```

Both runs produced SHA-256 `e8a2cf2b3dfa9c581cfbc1b2f1cace5714a8aa3998ac4acdf3bcb730911242bb` and `cmp` reported identical bytes. The comparison ran 21 shared requests against six candidate schemas and the existing gate, plus the unpaused lock control. All three tests passed.

The comparisons use generator 0.8.0 and Cedar 4.15.0 in a standalone Cargo workspace. Generator 0.8.0 pins `cedar-policy-core = "=4.15.0"`. Generator 0.9.0 pins `cedar-policy-core = "=4.16.0"`. Resolving generator 0.9.0 alongside `cedar-policy = "=4.15.0"` in a temporary manifest failed offline with a Cedar Core version conflict. Both manifests are published with their respective crates.
