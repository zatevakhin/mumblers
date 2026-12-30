## Purpose

Define the later managed-server milestone and its Rust client operations. Configured operation enforces permissions without requiring persistent accounts or a live editor.

## ADDED Requirements

### Requirement: M1 Registered identities [C26, C34, C50, C64, C66, S26, S34, S36, S49, S62, S63]
The managed server SHALL support authorized registration, certificate or password-backed identity, rename and removal with protected identities. Registered user IDs SHALL be distinct from transient sessions. The client SHALL expose typed UserState, QueryUsers and UserList operations and results. Persistent profiles and authorized last-channel preference SHALL survive restart.

#### Scenario: Register, reconnect and unregister
- **WHEN** an authorized registration succeeds and the user authenticates again after restart
- **THEN** the user recovers the same registered ID, authorized profile content and eligible last channel with a fresh session; a supplied name alone cannot claim the account
- **AND** wrong user password, required missing certificate and authenticator failure are distinguishable. A client cannot assign its own ID or certificate hash

#### Scenario: Manage the directory
- **WHEN** an authorized caller queries IDs or names, sends an empty UserList query, then edits a record
- **THEN** QueryUsers returns aligned canonical pairs omitting unknowns; UserList returns IDs, names and available last_seen and last_channel. A supplied replacement name renames; omission for an identified record unregisters it
- **AND** changes reach active clients, the unsigned 32-bit maximum unregister sentinel clears registration rather than becoming an ID, and protected or denied edits leave state intact

### Requirement: M2 Live channel and policy changes [C44, C45, C46, C47, C61, S39, S49, S67]
Authorized clients SHALL be able to create, edit, reparent, link, unlink and remove channels. The server SHALL validate identity, hierarchy, limits and rights and publish authoritative changes. Managed policy changes SHALL update affected clients and enforcement together.

#### Scenario: Edit the tree
- **WHEN** a caller creates a named child without channel_id and edits it using the assigned ID
- **THEN** peers observe its parent, name, description or hash, position, temporary status and maximum; links_add and links_remove affect just the requested edges, and restrictions reflect each recipient
- **AND** removal by ID cleans memberships and references, empty temporary rooms expire, and invalid names, cycles, excess nesting, prohibited temporary operations and root removal cannot corrupt the tree

#### Scenario: Change effective policy
- **WHEN** an authorized operator changes a supported live server limit or displayed root name
- **THEN** clients receive the relevant ServerConfig or ChannelState delta and subsequent operations use the advertised policy, without resetting omitted fields

### Requirement: M3 Live permissions [C57, C58, C59, C63, S44, S46, S60]
Managed clients SHALL query and edit channel ACLs and groups. The server SHALL evaluate inheritance, scope, group membership and user or group grants and denials against the authenticated actor. Read-only inherited information SHALL not be writable. Permission changes SHALL invalidate affected views and routes.

#### Scenario: Edit a parent rule
- **WHEN** an authorized client queries a parent ACL then changes an inherited group and a rule applying to descendants
- **THEN** the reply exposes inherit_acls, group inherit and inheritable flags, added, removed and inherited members, rule apply_here and apply_subs flags, subject and grant and deny masks
- **AND** affected children reflect effective rights, clients receive permission invalidation and refreshed entry information, and subsequent entry, speech and text honor the changes

#### Scenario: Unauthorized edit
- **WHEN** a caller without the required right attempts a privileged action
- **THEN** the server refuses with an applicable typed denial and available permission, actor scope and channel, without exposing restricted information or changing rights

### Requirement: M4 Moderation and bans [C53, C54, C62, S51, S61]
The client SHALL support typed kick, ban and BanList query or replacement. The managed server SHALL enforce authority, distinguish actor and subject, notify affected users, persist bans and enforce them at admission until removed or expired. Extension-only selectors SHALL be distinct from the v1.5.939 combined ban flag.

#### Scenario: Kick versus ban
- **WHEN** an authorized actor removes a user with a reason
- **THEN** peers see UserRemove with subject, actor, reason and ban status; a kick alone permits later admission but a matching active ban still blocks it after restart
- **AND** only the newer docs profile independently selects certificate and IP bans; an unsupported selective request cannot silently broaden its scope

#### Scenario: Replace the list
- **WHEN** a permitted client queries then replaces bans
- **THEN** address, prefix, name, hash, reason, start and duration round-trip, expired entries stop blocking and invalid prefixes or unauthorized changes leave the prior list effective

### Requirement: M5 User diagnostics [C67, S64]
The client SHALL request UserStats by live session and distinguish stats_only from a full response. The server SHALL disclose only authorized fields and reflect actual activity. The newer rolling statistics extension SHALL be interpreted separately from baseline counters.

#### Scenario: Inspect connectivity without disclosing identity
- **WHEN** an authorized caller requests statistics during traffic
- **THEN** directional good, late, lost and resync counts, packet counts, ping means and variances reflect that session; stats_only does not return private identity fields
- **AND** a permitted full query exposes available version, codec, certificate, address, bandwidth, connected and idle time subject to privacy rights. Rolling counts include their own window if supplied; absence on v1.5.939 is not zero
