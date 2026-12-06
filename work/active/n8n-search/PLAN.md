# n8n workflow search

| Slice | Outcome | Status |
|---|---|---|
| 01-search | Private Mastra session searches n8n via broker-owned OAuth | Offline adapter only; authenticated custody and live journey missing |
| 02-oauth-custody | Broker owns encrypted read-only OAuth grant and renewal | Synthetic candidate; onboarding, identity, review and live proof pending |
| 03-native-fixture | Verify synthetic OAuth scope and fixed workflow search against native n8n 2.45.7 | Source-only fixture |
| 04-private-action | Gate the proven search behind a dedicated workload and exact live owner-session check | Source prepared; independent review and real verifier pending |
| 05-one-time-admission | Separate one-use proof admission from live rechecks in an admitted call | Source tested; independent review and real issuer/verifier pending |
