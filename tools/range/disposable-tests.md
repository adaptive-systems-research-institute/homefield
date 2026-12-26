# Disposable integration tests

The `disposable_test` workload runs one named integration test in a fresh
disconnected Linux VM. Use it for real-clock checks and disposable changes
inside an isolated fixture. The estate export stays read-only. The test
can write only its scratch directory. It must remove the scratch contents
at teardown. The guest receives no network interface, mounted host
directories, provider credentials, model or proxy.

## Worker entry point

Commit the candidate in the Homefield issue workspace before running.
Use the provisioned runner from the repository root. It builds the Linux
test and CLI offline, provisions a new VM, runs the safety drill and two
preflights, and discards the guest on success or failure. It creates the
controller socket only while a check needs it. Workers need no existing
socket, manual key or receipt.

```sh
runner="$HOME/.config/homefield-range/local-tests/run"
"$runner" install credential_broker::range_broker_short service:management service:website
"$runner" install credential_broker::range_broker_default service:management service:website
```

Use the run ID and SHA-256 printed on completion to check the result.

```sh
"$HOME/.config/homefield-range/local-tests/verify" "$run_id" "$index_sha256"
```

The runner arguments are the Cargo integration test target, the exact ignored
test name, and the synthetic target IDs. Use one test per invocation.
The test function name starts with `range_`. Run serially. The test
harness generates fresh fixture keys inside the guest. Never supply
personal keys. Ordinary CI skips these private runs.

The short test signs a seven-second setting. The other uses the shipped
five minutes. Both wait on the VM clock until near the deadline, enter an
adapter, hold its capability across expiry and then attempt a separate
issuance. Each test requires both refusals and zero effects. The ordinary
suite tests exact equality, scope, issuer failure and revocation with a
controlled clock.

## Evidence and failure handling

The local controller uses the [disconnected proof protocol](disconnected.md).
It binds the test revision, exact test, artifact inventory, seed, settings
and runtime to one private run. Keep the printed run ID and index digest
in private operator records. Verify the index independently before
counting a run. Only a completed, single-test result with matching boot,
baseline and closed VM counts. A local unit test, skipped test, partial
receipt or controller readiness alone cannot qualify the run.

Stop with `touch "$HOME/.config/homefield-range/local-tests/STOP"`.
Wait for teardown. A failed admission or test leaves evidence in the
private run directory. Fix ordinary setup problems before starting a
fresh run. A safety failure stops the campaign. Never share a receipt
between tests or retry an uncertain effect.

The operator installs the host kit separately on the Apple Silicon
worker host. It pins vfkit, the Linux kernel, the guest observer, the
external Ed25519 fixture signer and the preflight binary. Build inputs
include the cached Rust toolchain and aarch64-unknown-linux-musl target,
Clang, the locked dependency set and the clean worker commit. The
controller serializes runs and accepts one exact ignored test from a
Homefield worker checkout. A new test must use synthetic identities,
bounded scratch storage and no network. The controller stops a run after
600 seconds and each VM after 510 seconds. Each future worker uses the same
runner from its own clean checkout. No kernel, VM image, keys or raw
evidence belong in Git. Hosted inference and external project comparisons
use their separate controllers.
