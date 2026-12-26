# Model, Detect and Harden profile report

The acceptance fixture exercises one Boolean repair on a synthetic management service. The signed catalog names the repair and its inverse. Preparation checks the original `no-public-management` property on the baseline, repaired copy and restored copy. Its artifact ID derives from the digest of the exact configuration bytes, finding and preparation evidence.

| Function | Acceptance evidence |
| --- | --- |
| Model | The CLI reads the management and website assets from the read-only inventory. The case checks that both are fresh and that the original export remains byte-for-byte identical. |
| Detect | The scheduler runs the same signed property against the management service responses before repair, after repair and after undo. It records a violation, a pass and a violation. |
| Harden | The external OpenSSH test identity signs a decision bound to the request, target and artifact. Dispatch consumes the resulting A1 allow once. A fresh request and signature authorize restoration of the exact original bytes. The ledger links that undo to the repair and counts each approval against its own asking decision. |

The suite resets the fixture for each refusal control. It checks missing approval, altered artifact bytes, a changed target baseline, a signature from another decision, an unrelated signing key, rejection, pause and expiry at the exact deadline. It also checks replay, Map, shadow and an A2 allow. The gate records A2 as computed. Harden dispatch refuses it before the broker. A fixture server stays running across repair and undo. A separate client sends requests over an anonymous Unix socket. The website reports unavailable until its page is present, then returns the page before repair, after repair and after undo. The management endpoint allows, denies, then allows the request again. The client observes those responses without inspecting the live configuration.

The independent ledger verifier checks the head and signatures after each case. The disposable controller supplies isolation, stop and revocation checks, monitoring and teardown. The test emits case outcomes and effect counts for the private run evidence. Model and Detect here refer to the two-service fixture. The broader Map and read-only exit cases are tracked in [TASK-028](../tasks/028-map-acceptance.md) and [TASK-035](../tasks/035-read-only-exit.md).

Reproduce the deterministic controls with `cargo test --locked --no-default-features --test install harden_range::harden_repair_controls -- --exact`. The ignored `install::harden_range::range_harden_repair` test uses the [disposable controller](../../tools/range/disposable-tests.md) and the IDs `service:management` and `service:website`. The specification pin is ADF 0.1.1, `e748909b4c01e3f993c0ad69c86b114f488f4870fcb38e99be75fd9e69f1d93d`.
