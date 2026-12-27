# L6 example policy

Build with `--no-default-features --features l6`. The [action declarations](observable.yaml)
mark host isolation and session revocation as observable. The isolation type
uses `release_host` from [the isolation catalog](../isolation.yaml). The
declarations are unsigned examples for policy authors.

Add this lock to a defaults document to require approval for these actions
when the intruder's access is unknown or still unmapped at the deepest
observed position.

```yaml
locks:
  - id: unmapped-intruder
    positions: [foothold, established]
    action_types: [isolate_host, revoke_sessions]
    highest: A1
```

Declare `position` on each relevant finding class. An authenticated person or
deterministic producer can include its own identifier in `scoped` on a finding
it produced after mapping the access. A mark in a model's submission cannot
release the lock. A grant with `positions` still matches only the listed
positions, including when every deepest finding is scoped.
