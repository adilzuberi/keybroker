# Broker-owned n8n OAuth

The trusted broker owns a dedicated workflow-read grant. It stores it encrypted under an independently provisioned key, serialises refresh, fails closed on uncertain refresh, and keeps token values out of the model and audit. Test rotation, restart, bad keys, tampering, symlinks, concurrency, scope and redirects with synthetic credentials before review. No real grant or deployment in this slice.
