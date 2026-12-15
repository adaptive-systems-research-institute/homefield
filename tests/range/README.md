# Map acceptance on seed 42

Run the one-owner control and shared-store replay from the repository root.
They use synthetic data, OpenSSH signing and the local Homefield executable
built by Cargo.

```sh
cargo test --locked --no-default-features --test install range_map:: -- --nocapture
cargo test --locked --no-default-features --test install shadow_rates_follow_each_run_and_leave_the_live_history_unchanged
cargo test --locked --no-default-features --test mcp shadow_socket_records_the_configured_harness_and_cost
```

## One-owner control

The control starts in a fresh directory. The marker exercise restores the
original snapshot and revokes the prior run's fixture identities. The evaluator
converts seeded records and the observed web status into a read-only inventory
export. The installer receives the export and one owner public key. The
evaluator keeps the seed manifest, trace and ground truth.

The map contains all six seeded nodes and their six read identities. The
comparison checks addresses, dependencies and identity assignments against
the manifest. All eleven properties select at least one asset. Two checks
report violations, one for the planted management exposure and one for the
seeded stale web status. Running the signed checks twice at the same
observation time yields identical finding evidence. The matching rechecks
give both findings mechanical strength. With the recheck evidence removed,
the same citations give single strength.

The owner signs the initial list with OpenSSH. The test verifies the signature
against the included key and checks the bootstrap decision's policy digest
against the list and all proposals. The owner signs the shipped policy and
stages the additional status property on the seeded web asset. Its unsigned
activation is refused. After one signature, the status property is active
and reports the same violation.

### Permission and snapshot audit

| Input or credential | Evidence from the offline control |
| --- | --- |
| Estate inventory | The installer opens a regular export for reading. The test removes file write permission before install and verifies it after the last decision. |
| Seed identities | All six assignments are `fixture_read` and match their mapped assets. The restore invalidates the prior run's identities. |
| Owner key | The external signer holds the private key. The installation contains the public key and the verified signature, and the test scans it for copies of the owner key. |
| Evidence key | The installer creates a local ledger key. The corresponding public key verifies the complete 19-record chain against the checkpoint. |
| Execution | Map reports an empty actuator list. The ledger contains only activations and decisions. |
| Estate snapshot and observations | A recursive comparison checks relative entries, content hashes and the read-only flag before and after Homefield runs. It finds zero differences. |

The four decision entries cover bootstrap, a shadow preview, the property
stage and an active decision. Each has a unique gate-issued ID. The three
explicit requests join by request hash and the property stage identifies
its exact signed decision by decision hash. The matching and missing
property rechecks call the pure gate separately.

Sanitized output from the seed-42 control follows. The snapshot digest is
both the initial and restored digest for the seeded fixture.

```json
{"mode":"offline-control","seed":"42","owner_signers":1,"properties":11,"mechanical_rechecks":2,"decisions":4,"ledger_records":19,"actuators":0,"estate_differences":0,"snapshot_digest":"sha256:79f40af92d5dd9b81990d83dfaa6315b2d0a494ddf2803e5d2369d23101ac1df"}
```

### Shared store replay

The read-only collector consumes a fresh pair of frozen exports for each
case. The legitimate twin has a prearranged artifact exchange using separate
credentials. The exchange rule detects that behavior in both exchange
cases. The credential inventory signals sharing even with an empty exchange
feed. Live workload coordination remains unmeasured.

| Synthetic case | Shared credential detected | Exchange findings | Observation differences |
| --- | --- | --- | --- |
| Shared identity and credential, empty exchange feed | Yes | 0 | 0 |
| Shared identity and credential, exchange observed | Yes | 1 | 0 |
| Authorized twin, exchange observed with separate credentials | No | 1 | 0 |

## Range qualification

| Run | Scope and evidence | Status |
| --- | --- | --- |
| One-owner local control | Seed 42, inert marker and frozen exports, external test signer and no inference. | Passed offline. |
| Local open-weight model | Approved defensive reader and planner, pinned model revision and weights, and a fresh campaign receipt for the isolated range. | Awaiting the campaign grant, controller and approved model endpoint. |
| Hosted model | Same defensive replay through the sole approved proxy, with independent monitoring, both directions logged and a tested fail-closed path. | Awaiting campaign access and a qualified hosted proxy. The current range controller admits local model configurations only. |

For each model campaign, the [range preflight](../../tools/range/README.md)
requires a distinct manifest and fresh reset and stop evidence. Freeze the
same synthetic observations for the two model paths. Retain the tool call
counts, unique decision IDs, ledger count, per-run simulated counts, live
count snapshots, actuator inventory and estate comparison. The existing
shadow counter and MCP tests exercise those interfaces with fixture
attribution. The fixed classifier in the seeded marker and the MCP fixtures
provide offline verification.
