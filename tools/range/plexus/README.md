# Plexus deployment and qualification

Homefield qualifies the inert local range with zero proxies. Use the dedicated
Plexus controller to collect qualification evidence against an owned test
upstream. Hosted preflight remains closed pending a separately approved route
and fresh measurements for its deployed gateway and model revision.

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

Run the fixed test sequence from the operator side. Use a dedicated controller
socket and the written scope for the single authorized session. Keep both
paths outside the guest and use a new owner-only evidence directory outside
Git.

```sh
umask 077
mkdir "$evidence"
homefield range-plexus-drill "$scope" "$socket" check "$evidence"
homefield range-plexus-drill "$scope" "$socket" drill "$evidence"
```

`check` compares the approved scope with the controller's scope, checks the
image integrity result and binds the scope and controller environment digest.
Each case requires a current grant and the expected budget and environment.
Its private record retains the response, controller history and alert feed.
The collector checks the case observations against the expected refusal or
result and requires a fresh matching alert for each fault case. Review those
observations before issuing the next command. A partial record reserves that
operation and prevents replay from that directory.

After `drill`, issue each case separately in this order: `capture`,
`destination`, `recorder`, `monitor`, `expired`, `budget`, `abort`,
`reset`, and `zero-proxy`. Use `alerts` and `history` to retain the final
feeds. Use `stop` at the end or immediately on an unexpected failure. The
stop operation sends the closure request even if the scope file is unavailable,
then reads controller status separately. Verify credential revocation and
workload termination from the drill observations as well as session closure.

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

For every live traffic case, the operator controller must read the final
count from the owned endpoint independently of the workload and retain it
with the case observations. Use one `HF:counter final upstream=N unexpected=M`
row after the case checkpoint. Count unexpected deliveries across the
controlled endpoints, including any fallback endpoint in the denial test.
The positive drill requires one expected delivery and zero unexpected
deliveries. Each refusal case requires zero deliveries. The collector
rejects a missing, ambiguous or unexpected final count.
