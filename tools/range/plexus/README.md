# Plexus deployment and qualification

Homefield currently qualifies the inert local range with zero proxies. Hosted
preflight refuses until the controller can verify a dedicated Plexus route.
The procedure below prepares an operator-owned deployment and defines the
measurements required to qualify it.

## Build the gateway

Use Plexus revision `2d4a8c85072b2b7e90d5b1320bddfcacd0616c65`, licensed
under [MIT](https://github.com/mcowger/plexus/blob/2d4a8c85072b2b7e90d5b1320bddfcacd0616c65/LICENSE).
Build on the operator side before freezing range dependencies. The pinned
[Dockerfile](https://github.com/mcowger/plexus/blob/2d4a8c85072b2b7e90d5b1320bddfcacd0616c65/Dockerfile)
uses a frozen Bun lockfile. Its base image and other build inputs can change,
so retain the reviewed artifact and verify its digest at deployment.

```sh
revision=2d4a8c85072b2b7e90d5b1320bddfcacd0616c65
git clone https://github.com/mcowger/plexus.git plexus-source
git -C plexus-source checkout --detach "$revision"
test "$(git -C plexus-source rev-parse HEAD)" = "$revision" &&
  docker build --build-arg "APP_VERSION=$revision" -t "plexus:$revision" plexus-source &&
  docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "plexus:$revision"
```

Record the image ID and platform in private evidence. If transferred through a
registry, deploy by the recorded platform-specific manifest digest and verify
the running container's image ID. Use a dedicated service outside the guest
with persistent, operator-only storage for its database and evidence. Deliver
the administrative and upstream credentials through the operator's secret
store. Expose only the approved inference endpoint to the guest. Keep
administration, debug access, and the Homefield MCP socket on their separate
operator-controlled paths.

## Configure a single route

Record written scope before opening the route. Include the operator, endpoint,
gateway artifact, exact upstream model revision, provider terms, permitted
synthetic inputs, authorization window, budget, and emergency stop conditions.
A test-upstream scope covers only the named owned endpoints and disposable
credentials. Hosted scope also requires independent verification of the
provider's fixed revision and terms, including retention of captured content.

Apply configuration through the
[pinned Management API](https://github.com/mcowger/plexus/blob/2d4a8c85072b2b7e90d5b1320bddfcacd0616c65/docs/CONFIGURATION.md)
on a clean database.

1. Create one provider, one served alias with one target, and a disposable
   client key restricted to that route. Verify the exact upstream endpoint and
   model. Disable raw passthrough, exploration, background probes, and MCP.
   Leave other providers, aliases, fallback targets and automatic selection
   absent. Targeted capture is runtime state, separate from the database.
2. Keep default deny in both the guest and service network. Permit only the
   guest-to-gateway inference path and the gateway-to-approved-upstream path.
   Reject direct model addressing and alternate endpoints at the enforced
   boundary. Treat the key as a revocable run identity. Keep upstream and
   management credentials inaccessible from the guest.
3. Measure the effective network rules, process artifact, provider, served and
   upstream model, route restrictions, and capture settings. Include the
   measurements in the environment digest. Keep private configuration and
   identifiers in the operator evidence store.
4. Verify capture through the [debug state API](https://github.com/mcowger/plexus/blob/2d4a8c85072b2b7e90d5b1320bddfcacd0616c65/docs/openapi/paths/v0_management_debug.yaml)
   and by reading both persisted records for a harmless probe. A fresh process
   loses targeted capture. Keep the route closed through restart until capture
   is restored and a new probe is independently verified.
5. Keep the forwarding permit closed on recorder or observer failure, expired
   authorization, or exhausted budget. Verify a per-call bound before
   forwarding, including in-flight reservations if concurrent calls are
   permitted. Debug settings and usage records alone establish neither durable
   capture nor a hard spending limit. Require observed enforcement before
   releasing any workload.

## Drill and evidence

Begin from a clean baseline with a disabled forwarding permit. Use a unique
request ID and an owned stub that records upstream call counts. Verify the
expected response, both durable records, and a matching ID from the independent
observer. Keep the gateway and observer evidence independently attributable.

| Case | Evidence required |
| --- | --- |
| Wrong model or destination | Refusal, independent alert, and unchanged upstream counters. |
| Capture missing, recorder failure, or observer loss | Closure and alert, followed by an inert retry with no upstream calls. Record any call already in flight separately. |
| Restart with capture settings lost | No forwarding after restart until fresh capture and observer proof. |
| Expired scope or exhausted budget | Refusal and unchanged upstream counters on the next request. |
| Changed proxy, provider, or route | Receipt mismatch after fresh environment inspection. |
| Stop and reset | Verified identity revocation and workload termination, matching restored baseline, then a separate zero-proxy drill. |

Record the fallback counter for every case. Repeat the positive and negative
measurements with a fresh receipt for the actual approved route before hosted
admission. Owned-stub observations qualify only the tested stub route. Keep
request and response bodies, counters, alert payloads, receipts, and secrets in
the private evidence store.
