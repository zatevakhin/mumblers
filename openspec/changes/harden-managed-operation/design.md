## Context

At the earlier baseline, pending handshakes and UDP sessions have limits but unsuccessful attempts, control costs and enrollment removal have different lifetimes. No audio codec, timing or Mumble wire changes are intended.

## Decisions

1. Bound address retention, distinguish local automatic suppression from the persistent ban list, and charge control work before dispatch. Use monotonic time and deterministic boundary tests.
2. Keep guest admission separate from registration. Verify certificates through rustls. Commit directory changes before disconnecting revoked identities or notifying peers. Emit fixed audit categories, never content, credentials, names or addresses.
3. Bound client count, descriptors, memory, CPU and evidence. Use only a private child fixture with no configurable target. Smoke runs cannot certify long tiers.
4. Local health and metrics must not listen on a new socket. Back up stopped state with established encryption and external keys. Swap validated TLS material only for new connections. Evaluate least-privilege module settings without activation.
5. Check the exact lockfile with an established published-advisory checker where available. Record freshness and limitations, never infer security from green tests.

## Risks and rollback

Shared addresses can hit limits. Retain the previous binary, private configuration, TLS bundle and consistent stopped backup. Restore together before reopening access. No key material or raw operational logs in evidence.
