# Disposable native n8n workflow search

This fixture stages only the disconnected Keybroker search package from a73ba28c38b7b9c33d9086df57ed599c7bf9afc4. It does not publish an action, enable an installed connector or supply a model with a credential. The exact existing n8n 2.45.7 amd64 image used for the reverse test on ai2 is `sha256:9a8d8dcea75667496695d7810d7e1fe018a65efb36cc499d347f3931b3957b5d`. Its public upstream tag resolves to [01cb29d88764465197742803801c62eff1f71516](https://github.com/n8n-io/n8n/tree/01cb29d88764465197742803801c62eff1f71516).

## Isolation

1. Independently review the exact fixture and launcher before executing them. Verify the pinned image and existing container read-only, recording only identity, image, running state and restart timestamp/count. Run `prepare-tls.sh /tmp` for the one-time test CA and server leaf. The leaf has both the fixture hostname and the normal adapter hostname. The fixture Go transport checks TLS and maps those two exact addresses directly to 127.0.0.1:25678, without DNS or a proxy. All setup and OAuth requests use the reserved synthetic hostname. The real adapter's configured HTTPS URL stays unchanged.
2. Launch the native image under `--network none`, `--pull never`, no published ports, read-only root and a fresh tmpfs n8n home and temporary directory. No original n8n configuration, credentials, data dir or mounts. Supply the disposable leaf/key only as read-only binds, readable by the default image user. Plan for a generous startup timeout for first-run SQLite migrations and shut down only verified fixture container IDs. Open the Node listener at 127.0.0.1:25678 with the following fixture configuration:

   ```text
   N8N_LISTEN_ADDRESS=127.0.0.1
   N8N_PORT=25678
   N8N_PROTOCOL=https
   N8N_HOST=n8n-fixture.invalid
   N8N_EDITOR_BASE_URL=https://n8n-fixture.invalid:25678/
   N8N_MCP_BASE_URL=https://n8n-fixture.invalid:25678
   N8N_SSL_CERT=/fixture/tls/native.crt
   N8N_SSL_KEY=/fixture/tls/native.key
   N8N_SECURE_COOKIE=true
   N8N_DIAGNOSTICS_ENABLED=false
   N8N_TEMPLATES_ENABLED=false
   N8N_VERSION_NOTIFICATIONS_ENABLED=false
   N8N_RUNNERS_ENABLED=false
   ```

3. Join the same disposable network namespace for the already available pinned Go 1.24 or compatible image. Mount the exact commit archive read-only and the CA PEM only. Set `KEYBROKER_N8N_DISPOSABLE=native-2.45.7`, `GOTOOLCHAIN=local`, `GOPROXY=off`, `GOSUMDB=off`, and private writable tmpfs/cache. Run `go test -count=1 -tags=n8n_native_fixture -run '^TestDisposableNativeN8nReadOnly$' -v ./internal/n8nsearch`. The test refuses non-loopback interfaces. The launcher should wait for native HTTPS readiness in the same private namespace before executing Go.
4. The test creates a synthetic first owner in the new temporary instance. It exposes one inactive, empty workflow to MCP and keeps a second workflow with the same search term hidden. It uses native dynamic registration and OAuth code/PKCE exchange with one explicitly consented `workflow:read` scope. The callback address is checked but never followed. The administration cookie is not available to the broker or token calls. The actual broker negotiates the native MCP endpoint and should return exactly one redacted preview and the expected metadata-only audit. The read-only native tool list must be a subset of the pinned allowed read mappings. The fixture never calls an execution or mutation MCP tool, never activates a workflow, and verifies that the revoked grant stops the broker.
5. Verify the actual image, no network/port/mount escape, meaningful fixture result, original container unchanged and absence of the exact fixture containers and scratch. Keep only the redacted status/report. The test uses no external connector or detected existing token. Stage-only fields and all transient account/grant material are discarded.

The fixture uses the real n8n authentication, workflow database and MCP protocol if it passes. The broker authority and short-lived synthetic credential holder are test implementations. It does not qualify Keybroker machine-session identity, protected production custody, any real organisation or workflow, or live integration.
