# L9 disposition conformance

ADF 0.1.1 publishes 49 core vectors and no L9 vectors. The four local L9
candidates use the published Appendix C comparator. The signed authority
tests separately exercise confirmation, replay rejection, expiry and closure.
Both builds replay the complete ADA-52 decision reference using its controlled
clocks and decision IDs. The signed tests separately use IDs issued by the
live gate.

## Comparison with pinned disposition policies

| System | Commit in the ADF source reading | How decisions about findings are governed |
| --- | --- | --- |
| Vigil | `877f00b` | Case closure, finding dismissal and exception creation are gated actions. Homefield uses the action catalog and the ordinary request gate for all three disposition verbs. |
| kodeblue | `0ec16f8` | Certain detections cannot be closed by a model. Allow rules expire. Homefield associates the class ceiling with its closing action and retains an expiry for both exception types. |
| AiSOC | `2400daa` | A human-confirmed prior can suppress a future alert. Homefield requires an external signature and checks the end of the resulting lease on every projection. |

The comparison uses the pinned ADF source reading in
`.adf-spec/docs/existing-systems.md`. It records policy semantics at those
commits. Homefield's tests use a disposable local installation and synthetic
findings. They measure the exact lease transitions and evidence in that
installation. They supply no comparative detection, alert-volume or
operational performance measurements.

## Local operation

Enable `l9` and review the unsigned entries in
`examples/catalogs/dispositions.yaml`. Activate the finding class and inverse
before activating its disposition types through the signed policy workflow.
Submit a normal action request with the enrolled asset and one cited finding.
A protected class uses an A1 closing action and its normal signed approval
pass. `disposition-execute` spends the live allow through the broker. An
exception initially records its lease and waits for a signed confirmation
before it can hide a repeat in the planner's finding view.

Use `disposition-draft` to obtain the confirmation payload and its canonical
signing text. Sign the exact bytes of `signing_text` with the registered
person's SSH key in the `adf` namespace. Put the armored signature in the
`signature` field of the returned `confirmation` object and pass that object
to `disposition-confirm`. Each signature binds to the decision hash and its
current lease end. Confirmation adds the authorized action's lease duration to
that end. Each renewal requires a fresh signature.

The planner's active view matches repeats by subject, class, producer and
property. Closure applies to the cited finding ID. The original stored
finding and property verification are available for audit. The view includes
recurrences again at expiry. Run `disposition-expire` in the local lease
maintenance cycle to reconcile due receipts and append verified end evidence.
