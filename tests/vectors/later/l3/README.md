# L3 conformance candidates

Run `cargo test --locked --no-default-features --features l3`. The pin is ADF
0.1.1 at `e748909b4c01e3f993c0ad69c86b114f488f4870fcb38e99be75fd9e69f1d93d`.

The pin contains 49 published core vectors, eleven core known answers and zero
published L3 vectors. The proposed cases here use the pinned two-grant input
and the existing offline translations. They exercise eight truth-table
combinations, seven Madrid boundaries and two schedule comparisons with an
in-hours positive control for each. The signed-store tests exercise separate
decision and execution reads and the disabled-feature B.6 cases.

The Wazuh-Autopilot candidate adds a synthetic hours-conditioned grant to the
retained `outside-hours` input. Outside hours still requires approval with the
same terms. At opening the fixture grant supplies A3. The AiSOC
`isolate-outside-hours` comparison records an L3 translation gap in the
retained report. The proposed isolation fixture models that window by
withholding a scheduled raise outside hours. A1 and A3 are Homefield
candidate outcomes. The AiSOC report supplies no native outside-hours
decision.

## Source bindings

Working hours are a signed defaults property with an IANA zone, weekdays and
an inclusive start and exclusive end on the same local day. The gate projects
the supplied UTC instant through the pinned time-zone database, including
offset transitions.

For rota and freeze data, include read-only A.5 source records in the trusted
estate observation. Register `source:on-call` with the boolean fact
`someone_on_call` and `source:change-freeze` with the boolean fact
`change_freeze`. Each fact names its own source as provenance and carries its
own `confirmed` and `fresh_for` fields. Keep the source record current too.
Omit a source or its fact on read failure. Both policy passes and dispatch
use their own observation and clock. Only grants listing the corresponding
condition read these inputs.
