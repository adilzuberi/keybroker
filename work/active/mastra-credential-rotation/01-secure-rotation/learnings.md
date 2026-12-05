# Learnings

- The existing Keybroker has only `system.status`; no trusted grant, production credential custody, or target-bound rotation adapter is live.
- The installed Manifest CLI persists local cache after rotation. Cache alone is not reliable for recovery from ambiguous replies or failed persistence.
- Factory's provider upsert replaces the stored key; omission clears it, and compare-and-swap semantics are unverified.
