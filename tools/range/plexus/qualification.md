# Plexus qualification

The isolated drill used the MIT-licensed Plexus revision
`2d4a8c85072b2b7e90d5b1320bddfcacd0616c65` and its Linux ARM64 executable
with SHA-256
`1c2a2a3e6b9d7ab43fd11d5ca848ee4a3e987e9b4b9c971d63febbf7d5a02229`.
The operator ran Plexus and one owned synthetic responder in disposable,
network-isolated VMs. The grant covered fixed synthetic inputs, disposable
identities, up to 100 reserved request slots across attempts, and USD 0.
The completed sequence reserved 53 slots within a two-hour session grant.

| Check | Observed result |
| --- | --- |
| Request and response capture | The owned upstream received one expected request and zero unexpected requests. The independent reader matched the gateway request ID. The operator matched all four captured request and response bodies across two persisted readbacks, including one after restart. |
| Wrong model and fallback | Plexus returned HTTP 500 for the unknown model at an upstream count of zero. The scope configured a single target and the run had zero fallback traffic. |
| Lost capture on restart | Targeted capture settings dropped on restart and the observer alerted. The upstream counter stayed at one. |
| Missing capture, wrong destination, recorder failure, monitor loss, expiry and budget exhaustion | The controller reported that it withheld the forwarding permit and discarded the VM in each case. The observations record a zero baseline and no inference attempt. The saved records lack an independent final upstream count per case. |
| Identity revocation and stop | Plexus returned HTTP 401 after key deletion and reload. The emergency stop reaped the VM before forwarding. A separate controller status read confirmed the session closed with no workload running. |
| Reset and zero proxies | A fresh VM returned to the empty baseline. A separate local drill confirmed that neither Plexus nor the stub was listening. |

The final observer feed contained nine alerts. The operator matched them to
the host observations and retained the receipts, logs and message bodies
privately. The Rust collector checks the case observations, bound receipt,
and matching alert rows. It requires an independent final upstream count for
each traffic case. The saved drill includes that count for the positive
case. The negative-case counts need a new authorized isolated session with
the operator's final observations. Offline tests cover the missing and
contradictory count refusals and receipt invalidation when the gateway,
provider, model or route changes.

## Hosted route

The evidence covers the owned test upstream. Hosted preflight remains closed.
A hosted route requires separate written scope, verified provider terms and
model revision, the deployed artifact and route measurements, and a fresh
drill on that route. The revocation test covers deletion followed by reload.
