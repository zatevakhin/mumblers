## ADDED Requirements

### Requirement: D1 Bounded admission and dispatch
The server SHALL bound source tracking, attempts, temporary failure bans, ordinary and administrative control and anonymous discovery with configurable limits.

#### Scenario: Threshold and recovery
- **WHEN** synthetic clocks cross a budget or repeated failed-auth boundary
- **THEN** excess work is refused before expensive dispatch, other eligible clients retain service and expiry restores eligibility without modifying administrative bans
- **AND** ordinary login, sync, administration and voice remain functional

### Requirement: D2 Access lifecycle
Managed operation SHALL enforce explicit guest policy and durable authorized revocation, protect the owner and produce redacted audit events.

#### Scenario: Revocation and renewal
- **WHEN** an authorized operator revokes an enrolled identity
- **THEN** live access and routing end, no stale privileges survive reconnect or restart, and guest eligibility follows policy
- **AND** expired certificates are rejected by standard verification and a valid replacement can be enrolled without sharing private keys

### Requirement: D3 Bounded reliability
The daemon and service module SHALL bound resources and support isolated correctness and endurance evidence.

#### Scenario: Storage and endurance
- **WHEN** simulated ENOSPC or interruption occurs
- **THEN** recovery preserves the last commit without filling disks
- **AND** opt-in private session runs enforce resource stop conditions and record CPU, memory, descriptors, client count, responsiveness, recovery and cleanup

### Requirement: D4 Private operations
Operators SHALL have local health metrics, encrypted consistent backups, offline restoration and validated certificate rotation without service activation by tests.

#### Scenario: Operator recovery
- **WHEN** valid or invalid TLS material is reloaded and an encrypted offline backup is restored
- **THEN** established connections survive, failed reload preserves prior identity, and restored private configuration, TLS and database agree
- **AND** no new public endpoints or plaintext retained backups are introduced
- **AND** restored registered identities and effective access policy match the snapshot

#### Scenario: Offline interruption
- **WHEN** a schema-1 backup fails before publication or the restore CLI receives an ordinary termination signal
- **THEN** publication is atomic without replacement, and restore reaps its child and removes only its private staging directory
- **AND** operators keep external revision and checksum records and reconcile private staging manually after uncatchable interruption

### Requirement: D5 Verification boundaries
Verification SHALL identify exact dependency pins, advisory coverage and independent acceptance status.

#### Scenario: Evidence separation
- **WHEN** automated checks finish
- **THEN** record versions, database freshness or missing prerequisites, failures and skipped checks without claiming independent approval

### Requirement: D6 Operational automation and remediation
The repository SHALL provide disabled-by-default backup scheduling and renewal hooks and report the full locked advisory result after supported upgrades.

#### Scenario: Scheduled backup
- **WHEN** the private encrypted job succeeds or fails
- **THEN** restore prior running state, retain a bounded set of successful bundles, report failure and permit offline restore of matching staged configuration, TLS and storage

#### Scenario: Restart failure
- **WHEN** an active service is stopped for backup and the supervisor accepts a start but initialization fails
- **THEN** retain pending recovery and prior bundles until TLS, storage and both binds succeed and the daemon signals readiness
- **AND** a previously inactive service remains inactive

#### Scenario: External renewal
- **WHEN** an external manager publishes expired, partial or valid material
- **THEN** retain valid previous credentials on failure, switch new handshakes on success, preserve established clients and enforce expiry

#### Scenario: Publisher preflight
- **WHEN** the renewal publisher prepares a new server chain
- **THEN** verify intermediate availability, hostname and server trust against intended client policy before changing the marker; local reload counters do not attest client trust
- **AND** reject the marker option on unsupported platforms

#### Scenario: Dependency remediation
- **WHEN** patched dependencies are locked
- **THEN** recheck published notices without suppression, include warnings and verify TLS, feature and WASM compatibility
