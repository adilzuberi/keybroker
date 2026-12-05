# Learnings

- n8n's native MCP scopes enabled workflows per user, not per client. Restrict the OAuth grant and expose only a fixed search operation.
- The requested ai1 identity and broker custody are not present in the alpha and cannot be inferred from a UID shared with the host user.
