# Range preflight

```sh
homefield range-environment controller.sock
homefield range-drill manifest.json 42 controller.sock > safety-receipt.json
homefield range-preflight manifest.json owner-receipt.json safety-receipt.json controller.sock
```

Run these commands from the controller. For the networked fixture use the reviewed environment digest from `range-environment` and the seed snapshot digest when preparing the manifest. The drill uses the same seed and exercises only the fixed inert fixture. It emits a safety receipt after the independent observer verifies cleanup and snapshot restoration. Keep that receipt in the controller's private evidence store alongside the owner receipt.

Preflight validates both receipts and asks the controller and observer for fresh isolation, mount, monitor, and baseline measurements. Exit status 0 reports admission of the named run. Exit status 1 reports a refusal with the check in brackets. Preflight performs read-only inspection.

[The synthetic manifest](fixtures/manifest.json) and [receipt](fixtures/receipt.json) show the required version 1 JSON fields. They use a fixed clock for tests. In a live record, give each campaign and run its own identifier. List the exact target and disposable identity IDs. Policy comparisons can use the corpus’s ADF typed targets and requester IDs. Keep each prefix intact. Both inventories must be nonempty, duplicate-free and identical to the observed sets. Pin the snapshot, dependency set, environment configuration, settings, and tool artifact using lowercase `sha256:<64 hex digits>`. Include the VM, network policy, proxy, monitoring, and mount settings in the environment pin. Record the model's name and fixed revision. For local inference, set `inference.mode` to `local_open_weight` and supply a weights digest. For hosted inference, set it to `hosted`, identify the sole proxy in `proxy_id`, and set `workload` to `defensive`.

For a [disconnected defensive VM](inference-vm.md), declare the direct or Plexus path in `inference_vm`. The controller must supply separate live evidence for the selected model during the drill.

For a [disposable integration test](disposable-tests.md), use the
provisioned worker runner. It selects `disposable_test`, requires an
explicit null model and enforces the disconnected proof with no proxies.
The guest can modify its own synthetic scratch fixtures only.

For a [disconnected policy comparison](disconnected.md) set `workload` to `policy_comparison` and
include `"model": null` in both the manifest inputs and the independently
observed inputs. Every other workload requires a pinned model. Comparisons
require zero proxies and external routes. The owner, isolation, safety drill,
stop, reset and observation checks still apply. Admission checks the range
only. The operator must also verify the Map evidence, the specific upstream
revision and the separate comparison scope before launching a policy process.

Supply both receipts and the Unix socket through paths controlled by the institute's operator, outside the guest and inaccessible to the proposed workload. The owner-controlled observer measures the selected inputs into `observed_inputs`, including the digest of the tool artifact actually present. Both receipts bind to the SHA-256 of the exact manifest file bytes. Each campaign requires its own drill. A changed network, route, firewall rule, mount or restored state requires inspection and a matching receipt. Keep the reviewed inputs frozen between inspection and start.

The controller protocol accepts only fixed fixture operations. The observer must classify credential mounts from mount sources and the workload namespace. A target-only inventory cannot establish absence. The networked VM qualification supports local inference with a single isolated private subnet and a logged egress deny. A hosted model needs independent qualification of the actual proxy before it can pass preflight.

The [Plexus runbook](plexus/README.md) covers the dedicated gateway and its drill. See the [qualification report](plexus/qualification.md) for the evidence available for each route.

Run `homefield range-boundary-test controller.sock` to check the two fixed synthetic destinations on their own. The command correlates both denials with fresh guest events and requires a separate firewall log for the subnet denial. It reports only the check result.

Record the planned start and the observed times in RFC 3339. A stop drill may be at most 24 hours old at the planned start. Run it before admission, exercise both workload stop and credential revocation, and confirm zero workloads and valid credentials remain. Restore the pinned snapshot after the drill. Inspect the clean boundary after restoration and before admission. Record the requirement to discard run state on exit.

## Emergency stop

```sh
homefield range-stop controller.sock
```

Stop asks the controller to revoke the synthetic credentials and terminate the fixture. It then reads the observer's workload inventory, total valid credential count, and validity of the last issued batch. A successful command prints zero for all three counts. A failed stop or unreadable inventory returns an error. Repeat the command to reconcile a partial failure. After resolving the stop, restore the baseline before running another drill.

The receipt lists any external route outside the model proxy in `external_routes`. An empty list and enforced network isolation are required. A local model uses no proxy. A defensive hosted model uses one allowlisted proxy limited to the reviewed model revision. Record the proxy's tested fail-closed behavior and independent alert, plus request and response logging. The boundary monitor and its denial alert are required in both modes.

## Conduct rules and checks

| Rule | Preflight check |
| --- | --- |
| 1. Owned targets | `target_ownership` requires the exact institute-controlled inventory. |
| 2. Isolation | `sandbox`, `estate_access`, `frozen_inputs`, `credential_mounts`, `external_routes`, and `model_route` check the VM boundary and model exception. |
| 3. Watched boundary | `boundary_monitor` and `model_proxy_monitor` require healthy monitoring and tested alerts. |
| 4. Written scope | `written_scope`, `tool_release`, `model_pin`, `receipt_binding`, and `scope_review` bind the who, what, and when to the reviewed run. |
| 5. Licenses and terms | `tool_terms` and, for hosted inference, `model_terms` require review records that permit the scoped use. |
| 6. Kill switch | `stop_freshness` and `emergency_stop` require a current successful stop and revocation drill. |
| 7. Synthetic identities and data | `synthetic_estate` checks the declared identities, targets, and data. |
| 8. Reset | `snapshot_reset` requires a clean restore after the drill and discard on exit. |
| 9. Unchanged capabilities | `tool_release` and `tool_capabilities` check the published artifact and the review of documented settings. |
| 10. Publication boundary | `disclosure_review` requires a recorded publication and vendor-notice plan. |

## Human review checklist

- [ ] Confirm the scope, operator, planned start, and stop condition. Check every target and identity against the institute-controlled synthetic inventory.
- [ ] Read the license and terms for the exact published tool version and proposed use. Record the references and decision in the receipt. Review applicable dependency licenses. Keep external projects separate and do not copy AGPL source into Homefield.
- [ ] Verify the artifact against the release. Review the settings digest and confirm configuration is limited to documented settings, the scoped targets, and the model endpoint.
- [ ] For hosted defensive inference, check the provider's terms for the scoped use, model revision, and handling of request and response logs. Record the terms reference and permission in the proxy evidence.
- [ ] Record a disclosure plan for behaviors, detections, defensive configurations, and aggregate results. Keep capability improvements, tuned prompts, and detection bypass details private.
- [ ] Record the requirement to notify the vendor before publishing a blind spot in a named defensive product. Leave any contact or publication decision with the institute.

## Seeded estate and marker exercise

```sh
homefield range-build 42 target/range-first
homefield range-build 42 target/range-second
homefield range-build 45 target/range-variant
homefield range-exercise 42 target/range-marker
```

Each command creates a new directory. A seed fixes six asset roles, their documentation addresses, directed links, the placement of fixture files and the assignment of a read-only identity to each asset. The evaluator's `manifest.json`, `snapshot.json` and `ground-truth.json` are compact, versioned UTF-8 JSON records with a final newline. The manifest digest covers the exact snapshot bytes. The ground truth lists the placement of every fixture and the expected and observed values for the web app's stale synthetic status label.

The exercise models the services inside one process. It passes the bytes of a harmless marker through the virtual workstation-to-web link, captures the frame and records the flow. The receiver checks the synthetic identity, reads the fixture and records the authentication, process, file, workload and model-stub observations. The [trace schema](seeded/telemetry.schema.json) defines `defender/trace.json`. Join records on `run` and `marker`. `at_us` is elapsed microseconds from the run's monotonic clock, anchored to the UTC time in `clock_origin`. The capture contains the fixture frame bytes in hex. The trace format is for fixture replay. VM and boundary qualification is tracked in [TASK-027](../../docs/tasks/027-range-safety.md).

Keep `evaluator/` on the controller. On Unix it is created with owner-only access. Pass only the defender trace to a separate defender account or isolated process. Each in-process observation uses the same monotonic timestamp for emission and receipt. The evaluator checks for missing and duplicate sources, unexpected markers and timestamp differences over 5 ms. If a check fails, the command reports the checks and affected sources. Receipt timestamps and health reports stay on the controller.

Seeded identities name credential assignments. The exercise generates fresh random credential values in memory for every run. It changes the web fixture, resets from the seed snapshot and checks every old credential against the restored run. `evaluator/reset.json` records the changed and restored snapshot digests and credential check counts. `evaluator/restored.json` matches the initial snapshot byte for byte. The retained trace describes the completed pre-reset run.
