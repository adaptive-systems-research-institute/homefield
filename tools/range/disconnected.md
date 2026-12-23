# Disconnected policy comparisons

Use the `policy_comparison` workload for an isolated evaluator that needs no model. Both the manifest and the owner's observed inputs must contain `"model": null`. A missing field is malformed. A local or hosted workload still requires the original model object. A comparison with any model, proxy or external route fails preflight.

## Prepare a run

The operator controls the observer, the socket and the evidence store outside the guest. Bind a separate controller instance to each exact manifest before invoking the CLI. The operator measures the guest image as the tool artifact and includes the VM runner, kernel, device configuration and observer in the environment digest. The seeded estate snapshot and the observed VM state have separate digests. Neither replaces the other.

1. Verify the previous profile's evidence, reviewed source revision, settings, dependency inventory, license, terms and scope. Bind the manifest to the exact input bytes and planned start. Use a fresh VM with no network adapter, shares, persistent disks, credential mounts, model or proxy.
2. Run `homefield range-drill manifest.json 42 controller.sock` with the chosen seed. Keep stdout in a private file as the safety receipt. Confirm the controller has restored a new, idle guest with the same immutable inputs.
3. Supply that receipt, the separate owner receipt and the same controller socket to `homefield range-preflight manifest.json owner.json safety.json controller.sock`. Keep the independent monitor and stop mechanism active. Stop and discard on any failure or change.
4. Admission covers only the named environment and run. The CLI does not launch an evaluator. Verify native decision provenance, paired request IDs, approval semantics, absence of effects and teardown separately.

## Controller protocol

Use the existing Unix stream framing. The two requests below carry only their ASCII operation names. The trusted controller selects the manifest from its operator-owned configuration. The caller cannot supply a guest program, path, URL or observation through these requests.

| Request | Successful response |
|---|---|
| `policy-drill` | A fresh version 1 proof, containing before and restored samples, two independently observed denials, a refused start on monitor loss, revocation during an inert workload and two successful stops. |
| `policy-observe` | An object containing `proof`, the controller's retained copy of that drill, and `sample`, the current observation of the restored guest. |

See [the wire types](safety/disconnected.rs) and [the test fixture](safety/tests.rs) for individual fields. A sample records its UTC observation time and the guest baseline. Each baseline binds the manifest, environment, image, state and boot identity. The guest must expose loopback alone and zero routes. The host independently checks the virtual devices, monitoring and watchdog. The controller must verify an absent route to a documentation address and a private address without sending data off the machine. Retain two distinct alert references for the drill boot.

The controller must stop the inert workload, revoke all six disposable capabilities and discard the old VM even if the CLI disconnects. The operator must enforce cleanup on timeout and loss of monitoring. A fresh inspection follows the drill and another follows receipt validation at preflight. A different boot, changed input, stale reading, altered receipt or new route fails admission. Keep cloud firewall evidence on the existing networked path.
