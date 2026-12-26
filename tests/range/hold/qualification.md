# Hold qualification

Homefield's Hold profile adds Isolate to Map and Harden. It runs approved A1 actions and gate-authorized A2 and A3 actions. Address blocks and host isolation use typed adapters, target-scoped credentials, leases and estate-wide limits. The qualification uses one disposable external owner key and the ADF 0.1.1 core.

Each signed action type declares what happens when Homefield loses access. The host fixture's hold setting leaves the control in place. Its release setting uses a target process that opens workload access when the owner session closes. The broker requires the backend to declare independent release support before admitting a release-configured action. The two service probes use their own sockets and keep responding after the issuer and authority store close.

## Health and evidence timeline

The integrated fixture prints `HF_HOLD_HEALTH` and `HF_HOLD_TIMELINE` JSON records with a scenario and timestamp. Use the decision hash to correlate a carried-out event with its expiry and notice. The 30-second signed lease starts at execution. A 20-second undo window prompts the owner at execution.

| Phase | Independent service observation | Authority or evidence check |
| --- | --- | --- |
| Before execution | Management and workload respond | Two distinct pending allows fill the configured limit. A third request goes to the owner at A1. The inbox retains the rate notice when a delivery channel fails. |
| In force | Management responds and the isolated workload denies access | The approved action raises the hourly count from two to three. The lease and undo window are measured from execution. |
| Access withdrawn | Management responds in both modes. Hold keeps workload access denied. Release restores it from the target. | The issuer becomes unavailable and the authority store closes. The independent release requires an armed owner session. |
| Restart and expiry under pause | Management still responds. The workload follows the results below. | The store returns the original execution from the ledger. Reconciliation adds at most one end and a second restart makes no further control call. |

| Target state at expiry | Ledger result | Homefield undo calls | Owner notice | Workload after expiry |
| --- | --- | ---: | --- | --- |
| Unchanged isolation, unrelated edit, or same-value write | `applied`, verified true | 1 | None | Responds |
| Action-set value changed by a person or by the independent release | `left`, verified true | 0 | None | Responds |
| Target control unreadable from Homefield | `failed`, verified unverifiable | 0 | End needs attention | Denied |
| Owner confirms before expiry in a separate admission | Confirmation with no lease end | 0 | Execution-time prompt | Denied |

The real-clock integration also checks a capability received before its exclusive deadline and used at the deadline, plus a distinct allow submitted for issuance after expiry. Both attempts must produce zero effects. Deterministic ledger and broker tests cover exact time boundaries, cross-target capability use, the trailing hour and failed or unverified inverses. The address and host predecessor suites preserve the ten-minute and one-hour lease cases respectively.

Run the portable fixture with `cargo test --locked --no-default-features --test install hold_range::qualification::integrated_hold_with_advanced_clock -- --exact --nocapture`. The two ignored qualification tests run only through the disconnected range controller. That controller retains receipt indexes and pass results. The portable fixture emits the detailed health trace and event timeline for inspection.
