# L11 asset field

An `l11` build adds `decoy.schema.json` as the `decoy` property of the A.5
asset definition. The field is optional. A true value excludes the asset
from routine Homefield work, including when the stored observation is stale.
An asset of type `outside_address` cannot carry a true value. The core
schema applies unmodified in a build without L11.

The installer verifies ownership independently of the asset's `owner`
field, which names a person responsible for it. Supply the verified asset
IDs to `DecoyInventory` and bind each monitored asset to an assigned source
with `Collector::watch_owned_decoys`. A marked asset outside that scope
remains excluded from routine work. It cannot pass placement readiness or
produce a contact finding.

Activate the `decoy.contact` class through the existing owner signature
process. An assigned source can then report a `decoy_contact` observation
for an inert asset using the asset ID, a timestamp and an evidence digest.
Routine host observations remain ordinary telemetry. Outside consumers
with unverified skip behavior appear as inventory gaps.

`actions.schema.json` checks the two local action types, `place_decoy` and
`remove_decoy`, after the core A.1 checks. Their arguments are empty because
the owner binds the slot and fixed content outside the request. Placement
has a duration and names removal as its inverse. Removal has no lease or
inverse. A core-only build treats L11 action declarations as unsupported.
