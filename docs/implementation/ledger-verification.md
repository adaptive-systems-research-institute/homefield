# Verify an evidence ledger

Retain the ledger's OpenSSH public key, the original signed A.10 signer list
and the installer identity outside the evidence directory. Verify a detached
archive of the numbered record files, or close the writer before opening its
directory. Verification is offline and uses only public keys.

```sh
homefield ledger-verify ./evidence ./ledger.pub ./initial-signers.yaml person:owner
```

The verifier checks each A.9 payload and signature, sequence, previous hash and
decision link. It checks the embedded request hash and approval references, and
uses the recorded signer history to verify approval signatures. A valid local
chain can be a surviving prefix. The command prints its head and reports that
suffix completeness cannot be established without an independent checkpoint.

Save the reported `sha256:…` value at a point when you know the ledger is up to
date. Keep it in a location outside the ledger's storage and administration
boundary. Pass that saved value to a later verification.

```sh
homefield ledger-verify ./evidence ./ledger.pub ./initial-signers.yaml person:owner \
  --head "$saved_head"
```

A matching hash verifies the chain through the saved head. An older hash still
in the chain verifies a prefix. An absent hash signals a missing suffix or a
different history. A valid independent copy can distinguish those cases because
it supplies the full prefix. The comparison requires an independently retained
checkpoint. Replacing the ledger and checkpoint together defeats it.

## Keep a record copy

Use a dedicated, pre-created directory on a filesystem that supports file
locking, hard links within the directory and directory sync. It can be on the
same machine. Keep both evidence directories, their containing paths and the
ledger key under an identity outside every catalog action's filesystem and
management permissions. Keep the replica outside the primary ledger directory
and its management boundary. Give each catalog adapter only its action-scoped
credential and keep evidence storage handles in the ledger service. Place the replica
elsewhere if catalog credentials can administer its host or storage.

Set `record_copy` in the owner-signed defaults to the destination's absolute
directory path, or use `null` for a local-only ledger. `AuthorityStore` applies
the setting on defaults activation and recovers it from committed defaults on
startup. A standalone ledger integration passes its authenticated defaults to
`Ledger::open_with_defaults`. A new destination receives the chain from sequence
one. The service creates separate files with the original record bytes and
syncs them in sequence order.

The store and ledger both expose `copy_status` for acknowledged records,
pending records and the last delivery error. The service attempts delivery
after each durable append, on startup and when called through
`retry_record_copies`. The retained local records are the retry source.
A delivery failure leaves the local record
committed and leaves any conflicting destination record in place. Retry only
copies records and has no action execution path.

```sh
homefield ledger-verify ./evidence ./ledger.pub ./initial-signers.yaml person:owner \
  --copy /mnt/evidence-archive/homefield
```

The command verifies both histories. It exits `1` if either chain fails
validation, the copy is unavailable, or the heads differ. If the copy is
behind, the local suffix has no matching independent checkpoint. If the copy
extends the local prefix, the command reports how many suffix records are
missing locally.

For `ended` with `result: left`, `verified: true` records a difference in an
attribute set by the action. Whether the original effect remains requires a
separate observation of the target.
