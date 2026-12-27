# L7 candidate cases

Run `cargo test --locked --no-default-features --features l7 --lib authority::store::tests::layers`.
The layer shape and six scope decisions are Homefield fixtures. The tests
generate disposable keys and sign the documents at runtime.

The organization signs the fleet and overlapping layers. The fleet signer
signs the site layer, and the site signer signs the desk layer. The desk
signer submits the grant. The fleet sets an A2 ceiling. The overlapping layer
sets an A0 lock and an A1 protected rule. The scope cases use the same grant
and vary only target membership. Separate controls change the named parent
or grandparent, corrupt a layer input, exercise missing and stale facts,
rotate a grant signer's key, and reject a revision with an unsatisfied witness.

The kodeblue test compares effective fleet mode on the repository's synthetic
host policy. The host cap remains part of the existing translator comparison.

Report the six proposed L7 scope decisions separately from the 49 decisions
published with the pinned specification. Both build configurations run the
existing README comparator, the ADA-52 reference replay and the eleven core
B.4 byte and hash checks. Live ledger tests check decision ID uniqueness.
