## Purpose

Give Rust applications and standard Mumble peers an authenticated, bounded session with observable startup and termination.

## ADDED Requirements

### Requirement: N1 Modern discovery [C04, S23, S24]
The client SHALL correlate discovery responses to the requested endpoint and opaque timestamp. When enabled the server SHALL answer valid unauthenticated extended-information requests with modern type 1 protobuf Ping, echoed timestamp, version_v2, current non-bot count, configured capacity and per-user bandwidth. Legacy discovery is outside the profile (C22, S13).

#### Scenario: Discovery does not create a session
- **WHEN** a caller queries a reachable server before authentication
- **THEN** it receives the requested facts without joining; a disabled service, malformed or minimal plaintext request generates no reply and the caller can time out
- **AND** authenticated traffic is not classified as discovery by its prefix, nor does a protected connectivity ping disclose extended discovery fields

### Requirement: N2 Trusted startup [C25, C26, C27, S25, S26]
Both endpoints SHALL require TLS for control. The client SHALL accept a configured host, port, verification name, trust roots and optional client identity. By default verify the server chain and hostname against system trust. Only explicit development opt-out disables verification. The configured connection deadline SHALL bound the entire attempt through sync.

#### Scenario: Trust and failure are explicit
- **WHEN** a valid matching server uses a trusted public or configured local authority
- **THEN** TLS succeeds with or without a client certificate as policy permits, including for a control-only client
- **AND** untrusted or mismatched servers fail before authentication, without automatic bypass; required missing client identity fails TLS or produces NoCertificate at admission

#### Scenario: A peer stalls
- **WHEN** resolution, TCP, TLS or a stream of incomplete handshake progress consumes the deadline
- **THEN** the application receives a timeout rather than readiness, distinct from invalid configuration, network, trust, protocol and rejection errors; the attempt releases its resources

### Requirement: N3 Complete control frames [C28, C29, C30, S28, S29, S72]
Both roles SHALL exchange ordered control frames with big-endian unsigned 16-bit type and 32-bit byte length, protobuf payload except raw type 1, and a 0x7fffff byte payload ceiling in both directions. Unknown types SHALL consume exactly their payload. The server SHALL ignore client copies of server-only notices rather than grant authority.

#### Scenario: Fragmented and future traffic
- **WHEN** headers and bodies split or coalesce during simultaneous reads and writes, including unknown types before or after sync
- **THEN** the next valid message arrives intact once; after sync the client exposes unknown type and raw bytes without inventing state
- **AND** client-originated Reject, ServerSync, PermissionDenied, ContextActionModify, CodecVersion, ServerConfig or SuggestConfig cannot change server policy or identity

#### Scenario: Large and invalid messages
- **WHEN** a permitted 128 KiB object plus protobuf fields crosses the connection
- **THEN** both endpoints process it; excess lengths fail before accepting the body, truncated frames end the affected connection and malformed known messages never count as successful operations or disrupt other sessions

### Requirement: N4 Supported peer profile [C22, C23, C31, S13, S31, S36]
The roles SHALL interoperate independently with stock Mumble client and Murmur v1.5.939 using modern 1.5 media. Each sends Version early after TLS, the client before Authenticate, with truthful release metadata and both version widths. Prefer v2; v1 compatibility fields do not imply pre-1.5 support.

#### Scenario: Interpret version without guessing support
- **WHEN** release 1.5.939 is encoded
- **THEN** v2 carries 1, 5, 939 in the high three 16-bit components with low component zero and v1 encodes 1.5.255; peer version, release and optional OS metadata are available to the caller
- **AND** an identified pre-1.5 peer receives WrongVersion from the Rust server or an unsupported-profile error from the Rust client. Unestablished compatibility is not reported as usable modern voice

### Requirement: N5 Session admission [C32, C33, C34, C35, S32, S33, S34, S35, S36]
The client SHALL send UTF-8 username, optional password only when supplied, access tokens, Opus capability and regular (0) or bot (1) type. The server SHALL validate identity, password, unique name, capacity and entry together before admitting a session. No rejected or abandoned attempt SHALL leave an occupant or reserved name.

#### Scenario: Friends sign in concurrently
- **WHEN** two people request the last place or names differing only in ASCII case
- **THEN** at most one is admitted; the other receives ServerFull or UsernameInUse and closure before sync. Guest names allocated for permitted anonymous joins obey the same limits and password policy
- **AND** an empty or invalid name when guests are prohibited gives InvalidUsername; incorrect or absent required server password gives WrongServerPW. Unknown client types gain no bot exemption

#### Scenario: Preserve the refusal
- **WHEN** a server sends Reject
- **THEN** the client reports rejection, supplied reason and numeric type including unknown codes, distinguishing server password, user password, authenticator, version, certificate and capacity failures from transport loss
- **AND** in the newer docs profile paused admission gives NoNewConnections (9); this is not required of stock v1.5.939

#### Scenario: Change access without a second login
- **WHEN** an authenticated client sends tokens-only Authenticate with several or zero tokens
- **THEN** the server replaces or clears that session's tokens, recomputes affected rights, and preserves identity, client type and occupancy

### Requirement: N6 Control liveness [C38, C39, S52, S53, S54]
The client SHALL send periodic control Ping after authentication and expose replies and latency. The server SHALL reply only in session, preserving the opaque timestamp including zero when present. Both roles SHALL report actual received counts, good, late, lost and resync totals and available ping means and variances, keeping peer and local statistics distinct.

#### Scenario: Silent voice is not a lost connection
- **WHEN** no one speaks but valid keepalives continue
- **THEN** control stays connected and matching replies update timing and counters; malformed or unrelated frames do not satisfy the client's valid-reply deadline
- **AND** expiry of that deadline or the server's configured authenticated inactivity timeout ends the affected session with an observable cause

### Requirement: N7 Session termination and retry [C40, C41, C42, C52, C53, S50, S52]
Local close, peer loss, timeout, self kick and ban SHALL yield distinguishable terminal results when the cause is known. Closure SHALL invalidate session-scoped state, stop voice, reject further submissions and finish pending waits. Retry after control loss belongs to the caller, not an automatic reconnect option.

#### Scenario: Reconnect with a reused number
- **WHEN** a connection closes and its caller explicitly reconnects
- **THEN** peers observe departure of the old session; the caller receives a fresh handshake, roster, version and media state even if numeric IDs repeat
- **AND** old handles, target registrations, pending commands, audio and events cannot affect the new session. Local close completion leaves no active traffic, and a failed retry does not restore stale readiness
