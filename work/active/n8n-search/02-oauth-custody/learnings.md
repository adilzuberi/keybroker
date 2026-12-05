# Learnings

- n8n exposes no advertised introspection endpoint; local expiry cannot prove remote non-revocation.
- A lost rotating-token response makes automatic retries unsafe. Persist an uncertain state before refresh and require recovery.
