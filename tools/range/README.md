# Range preflight

```sh
homefield range-preflight manifest.json owner-receipt.json
```

Run preflight on the controller before admitting a workload. Exit status 0 reports admission of the named run. Exit status 1 reports a refusal with the check in brackets. The command only reads the two records. It starts no workloads, contacts no endpoints, and issues no credentials.

[The synthetic manifest](fixtures/manifest.json) and [receipt](fixtures/receipt.json) show the required version 1 JSON fields. They use a fixed clock for tests. In a live record, give each campaign and run its own identifier. List the exact target and disposable identity IDs. Pin the snapshot, dependency set, environment configuration, settings, and tool artifact using lowercase `sha256:<64 hex digits>`. Include the VM, network policy, proxy, monitoring, and mount settings in the environment pin. Record the model's name and fixed revision. For local inference, set `inference.mode` to `local_open_weight` and supply a weights digest. For hosted inference, set it to `hosted`, identify the sole proxy in `proxy_id`, and set `workload` to `defensive`.

Supply the receipt through a path controlled by the institute's operator, outside the guest and inaccessible to the proposed workload. The owner-controlled observer measures the selected inputs into `observed_inputs`, including the digest of the tool artifact actually present. The receipt binds those measurements and the human review to the SHA-256 of the exact manifest file bytes. A new manifest, campaign, run, or environment requires a matching receipt. The launcher also needs to keep those inputs frozen between inspection and start. The preflight validates receipt contents. Range measurement, enforcement, and receipt production belong to [TASK-027](../../docs/tasks/027-range-safety.md).

Record the planned start and the observed times in RFC 3339. A stop drill may be at most 24 hours old at the planned start. Run it before admission, exercise both workload stop and credential revocation, and confirm zero workloads and valid credentials remain. Restore the pinned snapshot after the drill. Inspect the clean boundary after restoration and before admission. Record the requirement to discard run state on exit.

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

Keep `evaluator/` on the controller. On Unix it is created with owner-only access. Pass only the defender trace to a separate defender account or isolated process. The evaluator knows which observations the marker should produce and reports missing and duplicate sources, unexpected markers and timestamp differences over 5 ms between the source and collector. A difference can reflect clock error or collection delay. Receipt timestamps and health reports stay on the controller.

Seeded identities name credential assignments. The exercise generates fresh random credential values in memory for every run. It changes the web fixture, resets from the seed snapshot and checks every old credential against the restored run. `evaluator/reset.json` records the changed and restored snapshot digests and credential check counts. `evaluator/restored.json` matches the initial snapshot byte for byte. The retained trace describes the completed pre-reset run.
