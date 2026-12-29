## Purpose

Let applications exchange text and on-demand content with the intended audience, and handle standard application messages without requiring a desktop UI.

## ADDED Requirements

### Requirement: T1 Directed text [C55, C56, C57, S48, S55, S56]
The client SHALL send and receive UTF-8 TextMessage with explicit session, channel and recursive tree selectors, including mixed lists. The server SHALL derive the actor from the connection, evaluate TextMessage permission for each destination and send once to each eligible recipient. Local acceptance has the limits in R4.

#### Scenario: Room, private and tree audiences
- **WHEN** Alice writes privately to Bob, then posts to overlapping permitted channels, listeners and a subtree including Bob
- **THEN** only Bob receives the private message; the second message reaches each authorized recipient once, including eligible descendants, with Alice's session, exact allowed body and corresponding selectors, without sender echo
- **AND** a server notice lacking actor stays unattributed; a client cannot impersonate such a notice

#### Scenario: Empty or forbidden audience
- **WHEN** Alice targets an allowed empty channel or a forbidden destination
- **THEN** an empty audience alone is not a permission denial; a forbidden action yields a scoped refusal and no unauthorized delivery, even if another selector overlaps

### Requirement: T2 Content policy [C61, S49, S57, S66]
Both roles SHALL respect effective text, HTML, image and blob limits. The Rust server SHALL count UTF-8 bytes for text and object bytes for images and blobs, not characters or the entire control envelope. Managed client submissions SHALL report known policy violations before sending.

#### Scenario: Boundary values
- **WHEN** a sender submits otherwise valid plain text of 5000 and 5001 bytes or individual permitted objects of 131072 and 131073 bytes at default limits
- **THEN** the smaller values fit and the larger values are refused without partial delivery or state change; an overlong TextMessage receives TextTooLong
- **AND** allowed HTML retains its permitted content, while disallowed markup is not distributed as HTML

### Requirement: T3 Profile and channel content [C45, C50, C68, S49]
The server SHALL supply small comments, textures and channel descriptions inline and use the schema's content hashes for large values. The client SHALL distinguish unresolved, resolved and cleared content and support RequestBlob by user session or channel ID. Both roles SHALL limit changes to authorized fields.

#### Scenario: Fetch only the current value
- **WHEN** a 127-byte comment is replaced by a 128-byte value, or a texture or description is advertised by hash
- **THEN** the client sees the inline comment first, then a hash, can request the corresponding object, and resolves a matching full UserState or ChannelState response
- **AND** unrelated changes retain current content, stale replies cannot replace newer content, and authorized reset clears the value and hash

### Requirement: T4 Context actions [C65, S65]
The server SHALL expose configured application actions via ContextActionModify with identifier, caption and Server, Channel or User context mask. The client SHALL expose additions and removals and send ContextAction with the selected ID and appropriate target. The server SHALL deliver only valid, permitted invocations to the embedding application.

#### Scenario: Action lifetime
- **WHEN** a user action is added, invoked against a live session and then removed
- **THEN** the application receives the valid invocation with caller and target once; later, unknown, unauthorized or wrong-context invocations are not executed

### Requirement: T5 Opaque plugin messages [C70, S69]
Both roles SHALL support PluginDataTransmission with opaque data, data ID and explicit receiver sessions. The server SHALL enforce declared size and rate limits, derive the sender and omit the recipient list on delivery. This is message transport, not plugin execution.

#### Scenario: Mixed recipients
- **WHEN** a valid message lists one connected recipient twice and another that has left
- **THEN** the connected recipient sees the original ID and bytes once with the real sender; nobody else receives them
- **AND** missing required application fields, empty audiences or exceeded limits never turn into broadcasts or disrupt ordinary text
