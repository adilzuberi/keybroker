# Learnings

- The existing Keybroker has only `system.status`; no trusted grant, production credential custody, or target-bound rotation adapter is live.
- The installed Manifest CLI persists local cache after rotation. Cache alone is not reliable for recovery from ambiguous replies or failed persistence.
- Factory's provider upsert replaces the stored key; omission clears it, and compare-and-swap semantics are unverified.
- Existing Unix socket authorises same-UID processes and cannot distinguish an owner from an agent. Never treat its caller field or filesystem ownership as a trusted human approval.
- An on-disk journal must resist truncation/rollback and same-UID modification; signature checks and file mode alone are not sufficient. No actual operator signer or custody adapter exists.
