## Context

No changes to decoded-media acceptance or recovery. At the earlier baseline, `src/server/managed.rs` rewrites directory.pb; live changes in `src/server/state/live.rs` and `acl.rs` are ephemeral. Official Mumble dfbac8d3d9c967003e74b4ffc5610f7d45e8f666 src/Mumble.proto defines control fields, not local storage.

## Decisions

- Keep schema and redb transaction code separate from native file selection. Use versioned tables with stable integer keys and protobuf values, and accept alternate StorageBackend implementations. Validate on open. No fallback or implicit conversion.
- Bootstrap an absent private directory. First managed start seeds configured permanent rooms, links, initial permissions and editable policy. Later starts use persisted records; retain runtime TLS, binds, secrets, configured token membership, limits outside editable policy and admission safety from the administrator. Use stable IDs, never temporary room IDs, for durable references.
- Sequence related mutations before notifications. Perform native I/O away from Tokio workers and shared state locks. Exclude active sessions, ephemeral counters, transient membership, media routing and temporary channels. Preserve registration, profile and ban semantics.

## Risks and rollback

Power loss may leave only the last committed version. Test interrupted and failed transactions and exclusive open. Restore an offline private backup together with its matching binary, config and TLS identity. Never open old storage as an empty server.
