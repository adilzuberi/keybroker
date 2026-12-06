# n8n workflow search broker candidate

Fixed action `n8n.workflow.search` lets an authenticated Mastra owner session search workflow metadata. It calls the fixed n8n MCP endpoint using a broker-owned `workflow:read` OAuth grant. The model supplies only a bounded search phrase and result limit; it receives only ID, name and active status. It cannot supply an endpoint, credential, tool name, project identity or write operation. Returned names are untrusted data.

This package is offline preparation. The public Keybroker alpha authenticates only the local account and has no credential-bearing n8n capability. The authoritative caller/session check, protected OAuth registration and custody, refresh/revocation, audit implementation, socket transport and deployment are not implemented. On ai1, Factory and operator share UID 1000, so that UID is not a harness identity. Do not mount a broker socket or issue credentials until a reviewed distinct identity and session binding exist. Never treat a claimed caller string as proof.

The adapter needs real n8n MCP protocol verification, actual workflow-read scope denial of execution/write, secure audit, grant renewal and restart/recovery checks, independent security review and a real private Factory session check. No network request or grant is issued by this candidate.

The client negotiates MCP 2025-03-26 and requires the server's tools capability. Subsequent requests carry the selected protocol header. n8n 2.45.7 uses stateless requests. If a compatible server does issue a session ID, the client retains it and refuses changes. An invalid acknowledgement or a revoked caller stops the sequence before search. The adapter verifies the bounded workflow preview and returns only ID, name and active status. These checks cover the disconnected adapter. The live Keybroker release still publishes only its health action.

The separate [disposable native fixture](../dev/n8n-native-fixture/README.md) stages exact n8n 2.45.7 and the fixed adapter for synthetic OAuth and MCP verification. Source review and an isolated runtime result are separate from connector deployment.

The pinned n8n tool includes each row's `availableInMCP` flag in its response. The broker now requires an explicit native flag on every returned row and projects only rows marked true. Missing, malformed or conflicting visibility stops the search. Hidden rows contribute no caller-visible data or counts. With a bounded native result limit, filtering may return fewer previews than requested.
