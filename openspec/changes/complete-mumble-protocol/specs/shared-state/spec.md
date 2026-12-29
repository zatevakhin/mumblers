## Purpose

Give applications a coherent view of membership, permissions and changes without mistaking local requests for server decisions.

## ADDED Requirements

### Requirement: R1 Initial roster [C36, C37, C43, S37, S38, S40, S41, S42, S43, S44]
The server SHALL send root ID 0, parents before children, deferred links after endpoints exist, and self and existing visible users before ServerSync. Sync SHALL identify self and carry configured welcome, bandwidth and effective root permissions. The client SHALL expose a usable snapshot at successful connect independently of UDP.

#### Scenario: Join a populated room
- **WHEN** Alice joins while Bob is present and Carol moves during synchronization
- **THEN** Alice can immediately resolve Bob, her own assigned session and membership, channel paths and root rights; destination rights are distinct from root rights
- **AND** concurrent changes appear in the snapshot or subsequent events without lost membership or duplicate occupants; other peers see one successful join

#### Scenario: Inconsistent or failed startup
- **WHEN** sync cannot resolve self, root or self's channel, or the handshake aborts
- **THEN** the client does not announce a usable session and the server retains no ghost after cleanup

### Requirement: R2 Snapshot and event continuity [C37, C40, C41, C48, C52, S41, S50]
The public Rust API SHALL provide a current coherent snapshot and a way to follow changes from it without an unreported gap. Events SHALL identify the affected session or channel and reflect applied state. Loss of events SHALL be observable and recoverable for current state, not misrepresented as replay of missed text or speech.

#### Scenario: A subscriber falls behind
- **WHEN** a subscriber misses a move, rename and departure while another subscriber keeps up
- **THEN** the slow subscriber sees a gap and can resume from a fresh consistent roster with no departed user; the other subscriber and the session continue
- **AND** a terminal disconnect remains observable even after event loss

### Requirement: R3 Stable selection and topology [C43, C44, C45, C47, C71, S37, S38, S39]
Channel identity SHALL be the server's ID, not its name. Both roles SHALL support distinct equal names under different parents. The client SHALL resolve IDs and root-relative path components, rejecting missing or ambiguous selections before submission. Only an unambiguous live session identifies a named user.

#### Scenario: Two rooms named Lobby
- **WHEN** Work/Lobby and Games/Lobby exist and Alice selects Lobby by name
- **THEN** join, move and text helpers report ambiguity without sending; selecting Games/Lobby or its ID identifies exactly that room

#### Scenario: Partial channel changes
- **WHEN** ChannelState supplies an existing ID with only a new position, empty description or zero maximum
- **THEN** present values apply, absent name, parent, temporary status, restrictions, can-enter, description hash and other scalars survive; unrelated updates do not erase links
- **AND** nonempty full links establish a set and links_add and links_remove change it without duplicate edges

#### Scenario: Invalid or removed channel
- **WHEN** a server update lacks an ID, creates a cycle or removes a channel
- **THEN** invalid input never aliases or removes root; valid removal leaves no dangling links, child paths, listeners or users pointing at the removed channel

### Requirement: R4 Submission and observed outcome [C48, C55, C57, C58, S40, S58, S59]
The Rust API SHALL distinguish immediate validation or submission failure, local queue acceptance, observed state, attributable refusal and indeterminate outcome. For state changes the caller SHALL be able to await the desired state with a deadline. Neither submission nor observation proves that a specific request caused a change.

#### Scenario: Join or refuse
- **WHEN** Alice submits a move to Games
- **THEN** acceptance alone does not move her; a matching authoritative self UserState or an already satisfied current state establishes membership
- **AND** an attributable PermissionDenied reports refusal, preserves all supplied type, reason, session, channel, name and permission fields including unknown numeric types, and leaves membership unchanged

#### Scenario: No correlated answer
- **WHEN** multiple outstanding operations make a denial ambiguous, the peer stays silent, or control fails after submission
- **THEN** the library exposes any denial independently and ends unresolved waits as indeterminate at deadline or disconnection, not as success or invented refusal; later authoritative updates still apply to the live session
- **AND** commands without protocol receipts, including text and voice, never promise remote delivery

### Requirement: R5 User state and departure [C48, C49, C50, C51, C52, C53, S40, S45, S46, S47, S50]
UserState SHALL merge present fields by subject session, distinguishing actor, registered ID and display name. Servers SHALL derive identity and enforce rights over self and other-user changes. Departure SHALL remove exactly the affected session, notifications and media referring to it becoming stale.

#### Scenario: Mute, move and speak
- **WHEN** a user self-deafens or self-mutes, or an authorized moderator moves, mutes, deafens, suppresses or marks another speaker as priority
- **THEN** affected peers observe the real actor, subject and changed fields; deafening implies mute, unmuting clears corresponding deafness and self changes cannot lift administrative restrictions
- **AND** omitted fields survive, including recording and profile data. Forged identity, hash or privilege changes and unauthorized moves do not apply

#### Scenario: Recording and leaving
- **WHEN** a user requests recording or stops recording
- **THEN** allowed changes reach peers as recording status and announcement; a prohibited start is refused consistently with advertised policy
- **AND** departure, kick or ban exposes supplied actor, reason and ban status, removes presence and subscriptions, and terminates self according to N7

### Requirement: R6 Effective permissions [C33, C51, C57, C58, C59, S34, S35, S44, S46, S58, S59, S60]
Configured channel, group and token permissions SHALL govern entry, speech, listening, text and privileged actions. The server SHALL answer PermissionQuery per channel with the effective mask. The client SHALL invalidate all cached masks on flush and refresh needed channels. Advertised entry restrictions and denials SHALL agree with enforcement.

#### Scenario: A restricted room and a full room
- **WHEN** a user lacking Enter requests a restricted channel, or an eligible user requests a full channel
- **THEN** the server sends Permission with the applicable bit and channel or ChannelFull respectively, without publishing a move; nonexistent destinations never imply success
- **AND** permissions for temporary access tokens apply only to that request; replacing persistent session tokens invalidates affected permissions and updates recipient-specific entry information

### Requirement: R7 Channel listeners [C51, S48]
Clients SHALL be able to add and remove channel listening without moving and set per-channel gain. The server SHALL enforce listener rights and both per-channel and per-user limits, synchronize visible subscriptions and apply removal to subsequent routing.

#### Scenario: Listen without joining
- **WHEN** Bob subscribes to Games while staying in Lobby
- **THEN** if allowed he receives eligible listener text and context 3 audio at the applicable gain until removal or revocation; his membership remains Lobby
- **AND** excess requests receive ChannelListenerLimit or UserListenerLimit without installing a subscription

### Requirement: R8 Server policy and advice [C60, C61, C69, S66, S67, S68]
The server SHALL advertise actual ServerConfig values for bandwidth, welcome, HTML, text and image limits, maximum users and recording. The client SHALL publish and merge partial changes with synchronized policy, applying limits to managed sends. SuggestConfig SHALL remain optional advice, with field presence preserved.

#### Scenario: Policy is not a suggestion
- **WHEN** a partial update disables recording or HTML or changes bandwidth
- **THEN** explicit false and zero values are distinguished from omission, other settings remain, and subsequent managed sends respect effective limits
- **AND** optional v1 and v2 version, positional and push-to-talk suggestions are exposed without forcing changes; the server omits unconfigured suggestions
