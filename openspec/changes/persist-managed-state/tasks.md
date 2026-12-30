## 1. Storage boundary
- [x] 1.1 P1: Pin redb, implement portable versioned transactions in storage, verify memory rollback, wasm32 build and minimal feature isolation.

## 2. Managed operation
- [x] 2.1 P2: Replace directory publication, preserve identity, profile, ban and owner operations; test exclusive access, private bootstrap, failed writes and offline restore in tests/management.rs.
- [x] 2.2 P3: Seed once and commit permanent tree, links, policy, ACLs and groups off runtime locks. Test edits, denied operations, temporary exclusions and recovery in tests/management.rs.
- [x] 2.3 P2/P3: Document backup, rollback and compatibility in README.md; exercise actual daemon termination, restart and regression suites.
