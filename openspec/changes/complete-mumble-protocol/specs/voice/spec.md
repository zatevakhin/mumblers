## Purpose

Let applications exchange attributed Opus and optionally PCM with ordinary Mumble peers, including when a network path fails during speech.

## ADDED Requirements

### Requirement: V1 Modern Opus agreement [C22, C23, C24, S13, S17]
The client SHALL advertise Opus in Authenticate, consume and publish server CodecVersion changes, and never originate CodecVersion. The server SHALL send the effective Opus selection with the required alpha, beta and preference fields before sync and publish any selection change. No pre-1.5 encoding, legacy relay, CELT or Speex support is required absent a demonstrated use case.

#### Scenario: Codec and wire version are independent
- **WHEN** a modern peer cannot use Opus or a selection changes to non-Opus
- **THEN** the affected party reports unsupported voice and stops incompatible media on both paths; required compatibility fields do not enable an old codec
- **AND** an incompatible newcomer cannot silently disable Opus for an existing room

### Requirement: V2 Protected media setup and recovery [C01, C05, C06, C07, C08, S18, S19, S20, S21]
Both roles SHALL use session-specific Mumble UDP protection with four bytes of overhead. The server supplies a key and client and server nonces, each 16 bytes, over TLS. Only successfully authenticated datagrams belong to a session. Setup, replacement and resynchronization SHALL preserve unaffected directions.

#### Scenario: Initial setup or replacement
- **WHEN** the server sends a complete fresh CryptSetup
- **THEN** the client exposes setup, sends no unsolicited echo and requires fresh reachability evidence before selecting UDP
- **AND** malformed full setup cannot become a partial update, duplicate setup cannot rewind traffic, and a client cannot install a replacement server key

#### Scenario: One direction stops decoding
- **WHEN** persistent failed reception warrants resynchronization
- **THEN** the receiver requests it with empty CryptSetup at a bounded documented cadence; the peer returns only its current sending nonce, client_nonce from client or server_nonce from server
- **AND** that receive direction resumes without restarting the other direction, the session or speech

#### Scenario: Endpoint changes
- **WHEN** a session's authenticated UDP source port changes at the same peer address
- **THEN** valid traffic continues at the new endpoint without replaying old state; invalid, duplicate or unassociated traffic is discarded without switching endpoints or attributing a speaker

### Requirement: V3 Observable reachability [C02, C03, C09, S22, S24]
The client SHALL distinguish control sync, local media availability, current UDP reachability, selected send route, observed receive route and actual speech. On IPv4 and IPv6 it SHALL probe the TCP peer address and port periodically when UDP is enabled, including during fallback.

#### Scenario: No speech in the room
- **WHEN** a socket opens but no current protected type 1 UDP Ping reply arrives
- **THEN** UDP is not reported ready; a bounded wait reports timeout, disabled service or disconnect as applicable
- **AND** a protected reply echoing the current opaque timestamp proves reachability, not speech, authorization or delivery; stale or tunneled replies do not count

### Requirement: V4 Automatic transport continuity [C10, C11, C12, C13, S11, S12, S71]
The same voice API SHALL work over UDP and TLS, including when UDP is disabled, unproven or loses either direction. TCP type 1 contains the raw modern type byte and protobuf payload inside TLS, not the unused UDPTunnel wrapper or another encryption layer. The client SHALL expose route changes without requiring the caller to resend old audio.

#### Scenario: Asymmetric failure and return
- **WHEN** continuous speech loses only outbound UDP or both directions while control survives
- **THEN** the client detects missing round trips within its declared deadline, switches to tunneled Audio, and resumes UDP Audio after current replies return within its recovery deadline
- **AND** both directions deliver current speech without reconnecting, changing sender or replaying the interruption; loss of all usable routes is reported, not silently queued indefinitely

#### Scenario: Mixed recipients
- **WHEN** a recipient starts without UDP, sends valid UDP Audio, then sends tunneled Audio and later UDP Audio again
- **THEN** the server selects TCP, UDP, TCP and UDP respectively for that recipient's return speech; an old association or a Ping alone cannot override that choice or change another recipient's route

### Requirement: V5 Public packet semantics [C15, C16, S02, S03, S04, S05, S06, S07, S08]
Both paths SHALL carry modern type 0 Audio with nonempty Opus, first-frame number, optional three-coordinate position and terminal flag. The server SHALL derive sender session, context and gain, never trust client attribution. The client SHALL expose the attributed packet without requiring PCM support. Respect the 1024-byte reference UDP datagram ceiling including protection.

#### Scenario: Ordinary speech and loopback
- **WHEN** Alice sends normal target 0, including frame zero, then a terminal packet and another burst
- **THEN** eligible peers observe her session, context 0, original frame numbers, Opus bytes and terminal flags; Alice gets no ordinary echo
- **AND** authorized target 31 returns only to Alice with context 0; a dropped packet does not prevent subsequent valid frames from arriving

#### Scenario: Invalid fields and private position
- **WHEN** a sender omits the target, supplies a reversed context header, malformed coordinates, empty data or an oversized datagram
- **THEN** an absent selector alone defaults to normal speech; explicit wrong direction, invalid shape, empty data or oversize never produces playback or misrouting
- **AND** valid XYZ reaches only matching positional contexts without exposing plugin identity; unmatched listeners still get eligible sound. Zero gain adjustment means unset. Missing server sender identity cannot become an invented speaker

### Requirement: V6 Speaker playout [C13, C17, C18, C19, S04, S05]
With audio enabled the client SHALL accept supported 48 kHz mono PCM frames, expose frame size and encoding errors, end speech with valid Opus-bearing termination and produce bounded, ordered decoded chunks per sender on either path. Chunks SHALL expose timing, sequence, speaker, context, position, gain and end status. Raw packet observations are not ordered playout.

#### Scenario: Simultaneous, delayed and missing frames
- **WHEN** two speakers overlap with a sequence gap, reordered packets, duplicates and a delayed copy across a route switch
- **THEN** each speaker plays independently in frame-time order without audible repeats, decoding reordered speech in sequence and concealing or skipping loss within the documented playout bound
- **AND** late data cannot rewind output, overflow cannot wrap time or sequence, and slow consumers observe loss rather than accumulating stale audio

#### Scenario: Fresh talkspurt or departure
- **WHEN** the sender terminates and resumes at frame zero, or resumes after five seconds of inactivity without termination
- **THEN** the next burst plays without stale buffered speech or a previous sequence watermark blocking it; other speakers continue
- **AND** clearing or disabling reception, departure and session replacement discard affected pending playback; re-enabling does not replay disabled audio

### Requirement: V7 Authorized audiences [C20, C21, S09, S14, S15, S16, S48]
The server SHALL enforce effective speaking, whisper, suppression, mute, self-mute, deafness, self-deafness and channel restrictions for every route. The client SHALL support per-session VoiceTarget registration, replacement and clearing. Only eligible recipients SHALL receive a frame, at most once per routed input.

#### Scenario: Room isolation and changes
- **WHEN** Alice and Bob talk in one room while Carol is in another unlinked room without listener rights or an explicit target
- **THEN** Carol receives neither voice; eligible linked peers and authorized listeners receive only their permitted streams, listeners with context 3 and configured gain
- **AND** moves, silence, mute, deafen and permission changes affect the next routing decision on both transports, including loopback restrictions

#### Scenario: Whisper selection
- **WHEN** Alice registers ID 1 through 30 with session and channel selectors, group filters, links and recursive children
- **THEN** the authorized union receives one delivery with direct whisper context 2 taking precedence over channel shout 1 and listener 3, not the target ID
- **AND** empty targets clear that ID; replacement and disconnect invalidate old routes. Reserved IDs cannot be registered and unknown targets never become room broadcasts

### Requirement: V8 Sustained independent interoperability [C14, S01]
Both roles SHALL sustain decoded two-way speech against independent stock v1.5.939 peers through loss, reordering, idle and path changes. Verification SHALL measure both directions separately against declared acceptance budgets, not infer success from a final packet or local readiness.

#### Scenario: A call survives a UDP interruption
- **WHEN** the independent call profile runs with the Rust client against stock Murmur and stock clients against the Rust server, keeping stock client paths healthy and controlling changes on the other leg
- **THEN** each direction meets the declared decoded continuity and recovery bounds on both transports, control remains live, speakers remain identifiable and no unrelated room receives speech
- **AND** the server follows actual switches by the controlled peer; no automatic recovery by an unmodified desktop client is presumed
