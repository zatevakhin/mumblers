## Purpose

Let an owner run a configured server for standard clients or embed the same service in a Rust application, without a registered account store.

## ADDED Requirements

### Requirement: O1 Configured service [S25, S26, S32, S34, S37, S60, S67, S70]
The first milestone SHALL support a server identity, bind endpoints, shared password, guest and certificate policy, capacity, welcome, default channel, channel hierarchy, groups, token grants and effective per-channel permissions without live administration. The daemon and library SHALL agree on the result of the same inputs and report invalid settings before listening.

#### Scenario: An owner opens a private server
- **WHEN** the owner initializes local configuration, sets a nonempty shared password, chooses a reachable bind address and permits friends into Lobby but not Staff
- **THEN** stock v1.5.939 clients with trusted server identity and correct password can join Lobby and talk, including with guest naming enabled; missing or wrong passwords fail and Staff entry is refused
- **AND** configuring a password does not grant management rights; unsupported management requests cannot report successful mutation or widen access

#### Scenario: Edit and start
- **WHEN** library configuration or the daemon's selected file and supported environment overrides specify a service
- **THEN** explicit overrides take precedence; malformed values, invalid endpoints, empty configured password, missing identity material, ambiguous parents, duplicate siblings, cycles and unresolved default or permission references produce actionable errors rather than panic or silent fallback
- **AND** equal names under distinct parents work by path, the configured server name labels root, and independent embedded instances do not share membership or policy

#### Scenario: Preserve the owner's setup
- **WHEN** the owner initializes, inspects or restarts a service
- **THEN** initial defaults are local-only; generated private material and sensitive configuration have owner-only access, ordinary diagnostics and config display redact secrets, and existing edits and server identity are not overwritten without explicit replacement

### Requirement: O2 Observable startup [S27, S70]
Startup SHALL report success and effective endpoints only when TLS service and UDP are both available. Stock operation SHALL use the same address and port for TCP and UDP, default 64738. Explicit separate ports SHALL be honored without claiming stock clients discover an alternate UDP port.

#### Scenario: Bind both or neither
- **WHEN** both ports are zero
- **THEN** one OS-assigned port is reported and usable on both transports
- **AND** failure to bind either requested endpoint reports startup failure, releases any partial binding and admits no session

### Requirement: O3 Bounded admission [S30, S33, S34, S41, S52, S73]
By default the server SHALL allow at most 64 unauthenticated connections globally and 8 per IP, with a configurable 30-second handshake deadline including TLS. Authenticated capacity and name uniqueness SHALL hold under concurrent admission. UTF-8 is supported; initial case-insensitive comparison folds ASCII, with deeper Unicode equivalence deferred.

#### Scenario: A stalled login cannot occupy a slot indefinitely
- **WHEN** the ninth pending connection from one IP or the sixty-fifth overall arrives, or a handshake exceeds its deadline
- **THEN** the excess or expired attempt ends without joining; timeout, error, refusal, cancellation and successful admission all release pending slots
- **AND** a later valid user can use the freed slot without displacing an existing user

#### Scenario: Select a permitted destination
- **WHEN** the preferred starting room is full or inaccessible
- **THEN** only an enterable room with capacity can be selected, checking an available authorized last room for registered users, configured default and then root; if none qualifies, admission fails without presence

### Requirement: O4 Enforced traffic limits [C61, S10, S57, S66, S67]
The server SHALL enforce configured per-user voice bandwidth on UDP and tunneled media, a default maximum of 200 authenticated UDP packets per second per user, and the advertised content policy (T2) with defaults of 5000 UTF-8 bytes of text and 128 KiB per image or blob. These are service limits, not control frame lengths.

#### Scenario: One participant exceeds a limit
- **WHEN** one sender exceeds the UDP quota or sends sustained voice above the configured bandwidth
- **THEN** excess media is not relayed, tunneling does not bypass the bandwidth limit, unrelated sessions and control keepalives continue and compliant traffic can resume

### Requirement: O5 Shutdown and update [S27, S50, S52, S70]
Both hosts SHALL distinguish requesting shutdown from observing completion or failure. Stop SHALL be repeatable, end admission, terminate pending and active sessions, stop media and release all bound endpoints. Runtime failure SHALL be observable by the embedding application or daemon exit status.

#### Scenario: Restart during a call
- **WHEN** the application requests shutdown or the daemon receives an ordinary service stop during a conversation and a partial login
- **THEN** no new user joins, clients observe closure, pending work ends and completion permits immediate TCP and UDP rebind without a fixed sleep or residual traffic
- **AND** restarting an updated executable with unchanged configuration preserves identity, password, rooms and permissions, not live sessions. Invalid replacement configuration fails visibly without rewriting the previous setup
