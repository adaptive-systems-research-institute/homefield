# Respond qualification

The disconnected guest runs `install::respond_range::range_eviction` against
the synthetic deploy identity and its dependent service. The owner signs one
catalog with the guest's disposable key. Three decisions mirror the pinned
credential revocation vectors. The test exercises approved A1 through a
signed second pass.

The Unix-socket service issues a session before revocation. Each subsequent
probe exercises credential authentication, session access or a read of the
store. Revoking the credential blocks new authentication. The session keeps
working until separately contained, and the revocation record shows that
verification failed. Store eviction clears the foothold and marker on the same
scoped identity.

The first clean check starts a quiet interval. A fixture event reintroduces the
marker at the next clock second. A failed repeat check invalidates the
interval, and a new observation supplies a distinct finding for the next
request. The test uses signed hourly limits of two and one to exercise the
automatic and approved paths. It claims recovery after two verified checks
span at least two seconds following the second eviction. The recovery links
both observations and the eviction's signed ledger records.

The second eviction commits the removal and its decision receipt in one
store update. The fixture drops the effect response at that point, then
reopens the ledger and reconciles the receipt. The allow remains spent, and
the recovered record retains the original state and feeds the quiet checks.

The outside-notice request is graded with the shipped defaults and an explicit
high-band grant. The only implementation in the fixture stages one file in
the owner's local inbox with the notice decision, recurrence observation and
recovery links. The test verifies the ledger against an independent head
checkpoint and asserts zero external sends.
