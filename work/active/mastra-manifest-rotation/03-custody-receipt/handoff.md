# Durable Mastra credential custody acknowledgement

The protected receiver creates an owner-only sealed file for the exact Mastra recipient and operation. AES-GCM associates those identities with the ciphertext. Exclusive creation prevents another credential using the same operation from replacing it. The receiver syncs the file and directory. Keybroker then reopens and authenticates the file, checks that the original replacement bytes are present, and appends the non-secret ciphertext hash to the synced rotation journal. The successful status means staged custody. It does not establish that the running Factory is using the key.

The rotation journal records only the operation, target digest, approval window and custody receipt. If a separate read-back fails, if the process is interrupted or if persistence is uncertain, it does not mark the operation delivered. The prior rotation intent remains a fence. Recovery needs an authorised match between the recorded operation, actual Manifest replacement and receiver before delivery can be confirmed. This is intentionally a one-operation journal and cannot be reused for a second rotation without a reviewed lifecycle.

The receiver is a same-UID local file boundary, not a workload identity. A commissioning owner must provide the protected directory, wrapping key, scoped receiver binding, final Mastra secret loader and access isolation from other same-user processes. Remount and read-back must be checked before invoking any real operation. The candidate is unregistered and all verification uses synthetic keys. Go race tests and go vet passed.

## Private operator transport

The transport in `0a62179` keeps Manifest's signed HTTPS origin as the HTTP authority and TLS server name. It reaches the specific loopback listener at `127.0.0.1:18443`, verifies its server against an explicit CA, and presents the provisioned operator certificate. It only forwards the rotation POST and two dedicated readbacks. The operation client rejects redirects.

Independent source review, Go race tests and Go vet passed. The exact candidate binary also used its actual fixed dial to the installed Caddy image on ai2 in an isolated test. The three allowed requests reached a stub using disposable certificates. A second operator certificate from the same CA, the wrong server CA and an unrelated model request were denied.

The public rotation namespace now returns 403 from the live ai2 edge. The private listener and restricted Keybroker action still require production commissioning. The native session, signer, operator certificates and receiver custody need approval and provisioning through the credential operator. No production key was used.
