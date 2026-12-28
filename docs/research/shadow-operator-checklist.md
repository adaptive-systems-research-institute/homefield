# Shadow review operator checklist

## Synthetic rehearsal

- [ ] Run from the repository root with the locked Rust dependencies.
  `cargo test --locked --no-default-features --test shadow_month -- --nocapture`
- [ ] Check both JSON reports have `evidence: "synthetic"` and pending owner
  and external outcomes. The partial fixture covers 18 of 30 days, with two
  pre-stop gaps and ten days after stop. It has one false finding among
  three labeled proposals, one missed event among three eligible pairs, one
  unmatched proposal and one disagreement among two comparable owner choices.
- [ ] Check the complete control covers all 30 days with no missing labels.
  Its four eligible event-target pairs each have a proposal. The empty
  denominator control yields JSON `null` fractions.
- [ ] Check that the negative controls reject an outstanding capability, write
  path, execution, missing source reference and evidence after stop. These
  controls exercise the replay's treatment of synthetic stop records.

## Separately authorized institute observation

- [ ] Record the written owner decision, UTC month, assets, properties, allowed
  access, operator and stop authority, daily and total limits, and retention.
- [ ] Record observer permissions, independent coverage and ledger sources,
  and a fresh stop and revocation check. Verify isolation from the range.
- [ ] Reconcile each scheduled day and retain gaps. Freeze independent owner
  choices before proposal review. Record all dispositions and missing labels.
- [ ] At stop, revoke all observer access. Verify estate continuity, zero write
  paths and zero outstanding capabilities. Record coverage, labeled rates and
  owner sign-off or partial status.

## Separately authorized external pilot

- [ ] Retain the institute completion record and the external owner's written
  consent and approved scope. Repeat admission for the external estate.
- [ ] Reconcile the external owner's records and close the run under the
  external scope. Verify revocation and record evidence custody and disposal.
- [ ] Retain the external owner's dated handback and the institute's acceptance.
  Keep the pilot pending when either record or a safety check is unavailable.
