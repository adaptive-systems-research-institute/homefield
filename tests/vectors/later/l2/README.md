# L2 candidate cases

`reversal.yaml` supplies the signed opt-in setting, scope and expected levels
for the local lifecycle tests. The harness derives signed policy and evidence
from the pinned read-only core fixture. It advances an injected clock without
touching an estate and reopens the same store across the hold.

The 0.1.1 pin publishes 49 core vectors and eleven B.4 core known answers.
It publishes zero L2 vectors. Run the corresponding core and candidate checks
in the same L2-only build.

```sh
cargo test --locked --no-default-features --features l2
cargo test --locked --no-default-features
```

The core decision reference test compares all published vectors with the
ADA-52 decision IDs, clocks and complete decision hashes. The L2 candidate
checks cover rejection, applied human undo, unsigned and signed early lift,
automatic lease expiry, a queued dispatch, scoping, policy digest membership
and recovery after an interrupted append.

Vigil's documented seven-day hold informs the fixture duration. The candidate
exercises Homefield's signed ceiling and A.11 lifecycle locally. The pinned
Vigil translation reference covers the core comparison, and native Vigil
execution is outside this fixture.
