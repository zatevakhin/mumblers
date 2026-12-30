## ADDED Requirements

### Requirement: P1 Portable storage boundary
The managed schema and transactions SHALL build for wasm32-unknown-unknown independently of native server dependencies.

#### Scenario: Backend isolation
- **WHEN** a caller supplies a fresh memory backend and commits a versioned record
- **THEN** the record is readable and an aborted replacement leaves it unchanged
- **AND** configured-only builds do not depend on redb

### Requirement: P2 Private accounts and recovery
Managed servers SHALL retain authenticated identities, profile data, eligible last rooms, bans and expiry without storing plaintext credentials.

#### Scenario: Recovery
- **WHEN** a managed daemon restarts or restores a stopped backup
- **THEN** account IDs, verifiers and bans survive and only authorized rooms are restored
- **AND** legacy, corrupt, missing or concurrently opened stores cannot silently start a new directory

### Requirement: P3 Durable management
Managed servers SHALL seed permanent configuration once and publish related edits only after durable commit.

#### Scenario: Live edits across restart
- **WHEN** an authorized peer edits rooms, links, group membership, inherited ACLs and editable policy then reconnects after restart
- **THEN** the peer sees the same permanent IDs, removals, metadata, effective permissions and enforced policy, not temporary rooms or sessions
- **AND** startup bindings, TLS and credentials remain operator controlled

#### Scenario: Write failure
- **WHEN** durable publication fails
- **THEN** peers receive no success or partial edit and recovery retains the previous committed state
