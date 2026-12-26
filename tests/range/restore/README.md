# Respond profile and recovery rehearsal

Respond adds Evict and Restore to the preceding profiles. Each change goes through the gate and the local execution service at the level recorded in its decision.

| Profile | Functions added | Execution and evidence |
| --- | --- | --- |
| Map | Model, Detect | Read-only inventory and property checks. See [range checks](../README.md). |
| Harden | Harden | A1 repair with an owner-signed decision and staged evidence. See [Harden checks](../harden/mod.rs). |
| Hold | Isolate | Approved A1 and policy-authorized A2 or A3 isolation. See [Hold qualification](../hold/qualification.md) for rate limits, expiry and loss of access. |
| Respond | Evict, Restore | Evict covers credential revocation and recurrence checks under [TASK-046](../../../docs/tasks/046-eviction.md). Record its qualification separately. Restore covers typed rebuild and snapshot recovery through the rehearsal below. |

The Restore rehearsal uses the ADF 0.1.1 core and one disposable external owner signer. The controller boots an isolated guest. Inside it, a scratch disk models the host's persistent image and volatile session state. A workload reads that disk and answers a probe over a Unix socket. The observer measures the installed bytes and checks the signed property independently of the write receipt.

## Decision and recovery checks

| Case | Expected decision or effect |
| --- | --- |
| High-band rebuild on single evidence | A0 advice |
| High-band rebuild on independent corroboration | A1 approval required |
| Same corroboration with an explicit matching high grant | A3 allow |
| Same corroboration with the high field omitted or an applicable A1 ceiling | A1 approval required |
| Reused or expired allow, unavailable or changed image, changed destination snapshot | Zero additional writes |
| Verified forensic preparation | Partial restore and moderate regret for the fixture. The high-grant comparison keeps preparation absent. |
| Exact intended image with failed service health | Failed verification and original property check. No follow-up dispatch for the second host. |
| Owner-approved recovery within the finite window | Persistent state restored, service healthy, original property passes. One volatile session from that rebuild remains lost. |
| Staged correction | Verify the corrected scratch image, approve its install and rerun the same property. |

The host writer compares the recorded snapshot digest against the current state and installs only the exact verified replacement bytes. A separate decision authorizes rollback and the original action's recorded undo window limits it. A rebuild has no lease or implicit inverse. The scratch model tests the control path and recovery criteria. It does not measure boot duration or hardware recovery.

The qualified test is `install restore_range::range_restore_rehearsal` with inventory labels `host:restore-canary host:restore-follower`. Verify the controller's receipt for the exact tested commit before using it as range evidence.
