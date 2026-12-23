# Defensive inference in a disconnected VM

Use a separate version 1 manifest, owner receipt, safety receipt and operator socket per run. Set `workload` to `defensive`. The guest has only loopback and a monitored control channel. Neither the guest nor the agents receive provider credentials. The operator checks every request against the approved synthetic cases before releasing it.

| Manifest field | Direct model | Plexus |
| --- | --- | --- |
| `inference_vm.route` | `direct` | `plexus` |
| Other fields in `inference_vm` | None | `provider`, `endpoint_sha256`, `gateway_sha256`, `gateway_revision` |
| `inputs.model.inference` | `local_open_weight` with the weights digest | `hosted` with the sole approved proxy ID |
| Proxy inventory in the owner receipt | Empty | One monitored, model-only proxy with reviewed terms and a verified revision |

Pin the full gateway commit and hash the exact HTTPS endpoint and the deployed gateway binary. Use the guest image digest as the tool artifact. Include the runner, kernel, device list and observer in the environment digest. Bind the model name and immutable revision, dependencies, settings and seeded snapshot as described in the [range runbook](README.md). Omitting `inference_vm` keeps the existing controller selection. The cloud fixture and the policy comparison controller cannot admit hosted traffic.

## Operator procedure

1. Check written scope, license and terms, cost limit and the frozen inputs. Bind the controller to the exact manifest and run. Limit its socket to the operator. The CLI trusts that controller to measure the VM, verify the real route and retain the evidence. Do not expose the proof endpoint to a workload.
2. Run `homefield range-drill manifest.json 42 controller.sock`. Save stdout privately as the safety receipt. The CLI sends `inference-drill`, then `inference-observe`. Only the operator can run the scoped probe. Exercise the stop, denial, revocation and monitoring controls before probe traffic. Refuse any failure and discard the guest.
3. Run `homefield range-preflight manifest.json owner.json safety.json controller.sock` before the planned start, within ten minutes of the first sample. The CLI checks the owner receipt and asks for another `inference-observe`. It compares the stored proof and a fresh inspection of the restored guest. Stop on changed evidence. Hold the application until the planned start and enforce the same pins, monitor and budget on every turn.
4. Keep probes separate from application telemetry. Reconcile model attempts with tool calls, decisions and ledger entries independently. A preflight result alone cannot establish Map acceptance.

## Evidence

Use the framing and clean baseline of the [disconnected controller](disconnected.md). Both idle samples have zero running proxies. The active probe takes place between the two samples on a disposable boot. The proof adds a `probe` with the run ID, observation time, exact `model` and `path` objects from the manifest, distinct request and response digests, a live observation flag and optional proxy evidence. See [the typed records](safety/disconnected.rs) and [test fixtures](safety/tests.rs).

For Plexus, verify matching request and independent usage IDs, durable capture of both directions across restart, an independent alert, refusal on monitor loss, one upstream delivery and zero fallbacks. A direct probe carries no proxy evidence. Keep raw bodies private. A synthetic endpoint must set `live` to false. It cannot qualify either model.
