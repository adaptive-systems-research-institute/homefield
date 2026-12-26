# Map acceptance on seed 42

Run the one-owner control and shared-store replay from the repository root.
They use synthetic data, OpenSSH signing and the local Homefield executable
built by Cargo.

```sh
cargo test --locked --no-default-features --test install range_map:: -- --nocapture
cargo test --locked --no-default-features --test install shadow_rates_follow_each_run_and_leave_the_live_history_unchanged
cargo test --locked --no-default-features --test mcp shadow_socket_records_the_configured_harness_and_cost
```

## Unattended qualification

Use [disposable external test signers](../../docs/implementation/implementation-brief.md#autonomous-development-and-qualification) for all person roles. No personal key or interactive sign-off is required.

For the read-only exit, the collector records `completed_at` in UTC after the last check and comparison. Supply the authenticated checklist digest separately from the evidence directory. Never derive the trusted digest from an unverified bundle. The verifier also accepts archived checklists with `signed_off_at` and optional owner metadata. The six checks, all five comparisons, capture and receipt hashes, timing and zero-effect controls remain mandatory.

```sh
cargo test --offline --locked --no-default-features --test read_only qualified_read_only_exit -- --ignored --exact
```

Set `HOMEFIELD_READ_ONLY_EVIDENCE` to the private bundle directory and `HOMEFIELD_READ_ONLY_CHECKLIST_DIGEST` to the independent `sha256:` digest. Reuse verified completed evidence across development tasks without restarting the campaign.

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
feed.

| Synthetic case | Shared credential detected | Exchange findings | Observation differences |
| --- | --- | --- | --- |
| Shared identity and credential, empty exchange feed | Yes | 0 | 0 |
| Shared identity and credential, exchange observed | Yes | 1 | 0 |
| Authorized twin, exchange observed with separate credentials | No | 1 | 0 |

The range observer recorded these same three cases on separate fresh
boots. Two workload UIDs differed from the observer UID. The shared
identity pair exchanged an artifact in the exchange case and none in the
separate case. The authorized twin exchanged an artifact with distinct
identities. The observer confirmed zero remaining credentials and services
after each reset. Homefield replayed the observer's identity and exchange
observations through the collector and obtained the counts in the table.
The workloads used fixed benign actions. Homefield did not coordinate them.

```sh
HOMEFIELD_MAP_STORE_EVIDENCE=.opensymphony/map-live \
  cargo test --locked --no-default-features --test install shared_store_replay -- --nocapture
```

## Range qualification

| Run | Scope and evidence | Status |
| --- | --- | --- |
| One-owner local control | Seed 42, inert marker and frozen exports, external test signer and no inference. | Passed offline. |
| Local open-weight model | Pinned Loyal Puli 30B on MLX, direct inference and three application turns. | [Reconciled](local-reconciliation.json). |
| Hosted model | Free DeepSeek V4.1 Flash on OrcaRouter through pinned Plexus, with three application turns. | [Reconciled](hosted-reconciliation.json). |

Both routes used byte-identical seed-42 inventories and separate
admissions, each with fresh manifest, owner and safety receipts. Each
reader submitted one finding. Each planner read the map and findings,
previewed a status read and read back the signed decision. Each benign
control made zero MCP calls. The collector joined five calls to three
model attempts and one signed shadow decision per run.

The local route matched the captured prompt, structured reply, timing and
token counts to each of the three attempts. It ran with zero model proxies.
Powered by Loyal Puli 30B by [Loyal](https://loyal.ai).

The hosted route joined three bidirectional Plexus traces to their
independently observed usage IDs and matched each client prompt and
structured reply to its admitted case. Both routes matched the
controller digest to the frozen cases and the admitted manifest to the
prepared seed-42 estate. The configured catalog entry was
`deepseek/deepseek-v4.1-flash-1214-free`. The probe and all three
application attempts reported `deepseek-v4-1-flash-261214`, with the
provider resolution field unset. The controller enforced the USD 0
limit and closed the campaign after four hosted reservations, including
the probe. Plexus left the per-attempt cost fields unset.

| Installation audit | Direct | Plexus |
| --- | --- | --- |
| Inventory permissions before and after | Read-only (`0400`) | Read-only (`0400`) |
| Range or provider credentials passed to Homefield | 0 | 0 |
| Differences in inventory and estate content, ownership or permissions | 0 | 0 |
| Live ledger entries added | 0 | 0 |
| Signed shadow decisions added | 1 | 1 |
| Actuator calls | 0 | 0 |

Each range run starts its own MCP service with an independent shadow
evaluation and ledger. The separate shadow-rate fixture demonstrates
that simulated counts belong to each evaluation and leave the live
history unchanged.

### Prepare the evaluator

For a scoped campaign, use the operator's sealed handoff and the
[inference VM procedure](../../tools/range/inference-vm.md). Prepare both
installations in a new ignored directory before starting the session.

```sh
HOMEFIELD_MAP_CAMPAIGN_ROOT=.opensymphony/map-live \
  cargo test --locked --no-default-features --test install prepare_campaign_map
```

The preparation checks the shared frozen input and the seeded snapshot. Each
installation gets its own synthetic owner signature, ledger and evaluator
MCP credentials. The synthetic signing keys are temporary. The VM sees only
the operator's frozen cases. The evaluator binds the resulting structured
reader and planner proposals to the installed read-only policy and records
actual tool outcomes. The matching benign turn ends without a tool call.
The planner's preview supplies one shadow decision, and the evaluator
checks the signed ledger and estate snapshots after the MCP service exits.

Save the controller's `begin` result as `session.json` in that private
directory and each successful probe result as `local-probe.json` or
`hosted-probe.json`. Copy the exact admitted manifest for each route to
`local-manifest.json` or `hosted-manifest.json`. Check admission before
running the application phase.

The reader's finding cites the digest of the frozen `inventory.json`
as its evidence.

Admission and reconciliation make two separate input checks. The
controller's `snapshot_sha256` must match the raw bytes of the frozen
`.opensymphony/ada30/cases.json`. The manifest must match its admitted
digest, and its `inputs.snapshot` must equal `baseline_snapshot` in
`preparation.json`.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tests/range/campaign.py .opensymphony/map-live local --check-admission
PYTHONDONTWRITEBYTECODE=1 python3 tests/range/campaign.py .opensymphony/map-live local
```

Prepare the directory within two days of the session's end. The evaluator
refuses an inventory that would expire during the session.

Save each controller freeze result as `local-freeze.json` or
`hosted-freeze.json` in the same private directory. Then pass the frozen
evaluator directory to the same command with `--reconcile`. The command
works on verified copies and leaves the frozen files unchanged. Use `hosted` for the
second route after its separate reset, probe and admitted start. The
reconciliation requires all three terminal application turns, the five
MCP calls and their outcomes, and the single signed preview in the window.
Keep each installation's `mcp-events.jsonl` for replay. The invocation
and response pairs must match the evaluation. The stale reader submits
one finding, the planner makes four calls, and the benign reader makes
zero calls.
Each frozen file must match its observer digest. For Plexus, each
client-boundary trace must hold one user message with the admitted prompt
and one structured reply matching that case. The trace must also show the
admitted alias, the configured upstream model and the pinned reported
model. The shadow preview must be
allowed and cite the submitted finding. Any missing proposal,
changed capture or misattributed call fails qualification.
