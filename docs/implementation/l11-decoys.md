# Respond with Deceive (L11)

The `l11` Cargo feature adds Deceive beside the Respond profile. The installed
CLI starts in the read-only Map profile. An owner selects
`Profile::RespondWithDeceive` in a local actuator and submits the two drafts in
`src/later/l11/actions.yaml` through the normal signature and activation flow, activating removal first.
The contact class has its own draft. The action catalog, defaults, gate and
ledger govern each request and retain the lease, rate limit and approval terms.
Core-only builds can reopen and verify the signed ledger of an installation
that used L11. If its active catalog includes a Deceive action, the gate
records `policy_unreadable` under B.6.

Bind a `DecoyEstate` to one owned, local service slot on a path the test
workflow must read. The installer verifies ownership independently of the map's
responsible person field. An operated third-party service or a service with
unknown or disputed ownership fails the check. The slot exposes one of two
fixed text formats, a synthetic invalid credential or a passive inventory
marker. Contact is a local observation from the assigned sensor. Its finding
contains an asset ID and evidence digest. The text has no code or destination.

Commit the decoy's `decoy: true` map entry before enabling the slot. Check that
every first-party consumer skips the entry, including any consumer outside
the usual map traversal. Missing registration, unreadable registration, or
unverified exclusion blocks placement. Pre-registration can remain after an
aborted placement or removal so routine readers keep skipping the reserved
slot. The inventory reservation alone does not expose content.

The local target implements `DecoyTarget`. Its update serializes registration
checks, ownership changes, operator writes and the marker change. Its
observation projects three boolean facts from that state for the signed
catalog.

| Fact | Observation |
| --- | --- |
| `decoy_ready` | Fresh registration on a verified owned service, verified first-party exclusion and an empty slot |
| `decoy_removable` | Verified ownership and the exact managed marker in the slot |
| `decoy_present` | The slot is occupied. Unreadable state yields an unknown observation. |

Retain a receipt for each committed change in the same local transaction.
On restart, reconcile unfinished dispatches from their correlated receipts
before reconciling leases. Each unconfirmed placement expires under its
original allow. Cleanup removes exactly the placement recorded by that allow
and preserves operator edits and later placements. Confirmation requires an
authenticated person before expiry. Independent removal requires a fresh
allow for `remove_decoy`. A verified removal ends the matching placement in
the ledger. It declares `lease: none` and has no inverse.

The owner should obtain legal advice before deploying content aimed at
intruding agents. Review the proposed content and where it will appear, verify
ownership and exclusion on each intended path, and keep all effects local.
The qualification fixture uses a disposable guest, a local workflow child and
an inert marker. Detection means that the local contact produced a finding.
The scope refusals and removal probe are separate observations.

See [the local candidate cases](../../tests/vectors/later/l11/README.md) for
the configuration and validation commands.
