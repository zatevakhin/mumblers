# mumblers

Experimental Rust client/server library for Mumble, aiming to mirror the feature set of [`pymumble`](https://codeberg.org/pymumble/pymumble) / [`umurmur`](https://github.com/umurmur/umurmur).

## Status

Work in progress. Expect frequent API changes and incomplete coverage of the Mumble protocol.

## Library Usage

### Minimal client
```rust
use mumblers::{ConnectionConfig, MumbleConnection};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ConnectionConfig::builder("mumble.example")
        .username("rust-bot")
        .build();

    let mut connection = MumbleConnection::new(config);
    connection.connect().await?;

    let state = connection.state().await;
    println!("session id = {:?}", state.session_id);
    Ok(())
}
```

### Channel selection

Use the server ID, a unique bare name, or a root-relative path such as
`Games/Lobby`. Name-based join, move and text helpers reject ambiguous or
missing selections locally. Use `find_by_tree` for explicit path components.

### Observing a join

`join_channel` returns local submission status. For an observed outcome, call
`let pending = connection.submit_join(id).await?;` then `pending.wait(limit).await`.
`JoinOutcome::Observed` means the state already matched or the server reported
membership, not that this request caused a move. `Refused` preserves the full
attributable `PermissionDenied`. Competing requests with ambiguous denials,
timeout and disconnect yield `Indeterminate`. Waiting does not cancel the
request. Later events still apply. Text and audio submission never promises
remote delivery.

### Ending a session

`close().await` waits for local transport and playout shutdown. A self removal
carries the original `UserRemove` and then a terminal `Disconnected` reason.
Retry explicitly with `reconnect().await`; obtain new subscriptions and playback
handles afterwards, even when the new server reuses the same session number.
Voice route changes never reconnect a control session.

### Snapshots and events

`connect()` requires a synchronized root, self and membership channel.
`snapshot_and_subscribe().await` returns a detached roster and a live receiver.
Apply changes by ID; overlapping events are possible. On `RecvError::Lagged`,
replace both with a fresh pair. This recovers current state, including
`is_connected`, not missed text or voice.

### Content and traffic limits

`ServerConfig` updates merge only present fields. `SuggestConfig` is advice.
Managed text and profile submissions check known policy; control envelopes
remain subject to the separate frame limit. Defaults are 5000 UTF-8 bytes,
131072 decoded bytes per image and 200 authenticated UDP packets per second.
`max_bandwidth` is a per-user rolling bit budget shared across both voice routes.

Comments, textures and channel descriptions use `image_message_length`
(default 131072 bytes per object). Send your own comment or texture with
`UserState`; editing only a channel description requires Write (1) there.
Send an empty value to clear it. Values below 128 bytes arrive inline.
For larger objects, a hash without a value means unresolved. Call
`request_blobs(RequestBlob { session_comment: vec![session], ..Default::default() })`
(or use `session_texture` and `channel_description`), then check the snapshot
after the corresponding state event. Only matching full values resolve the
current hash. Retrieval requires Traverse (2) in the subject's room. Content
identifiers use the protocol's SHA-1 via ring, not an identity check.

### Suggestions and context actions

`MumbleEvent::SuggestConfig` and `state().await.suggestions` expose advisory
`version_v1`, `version_v2`, `positional` and `push_to_talk` without changing
client settings. Omission differs from explicit false or zero.

An embedded server can call `handle.add_action(modify, required_mask).await?`
with a `ContextActionModify` identifier, caption and context bits (server 1,
channel 2, user 4). Drain its bounded receiver of `Invocation { caller, request }`.
The server checks Traverse and the required bits at root, the specified room,
or the live subject's room. `handle.remove_action(id).await` withdraws it.
Clients observe `MumbleEvent::ContextActionModify` and the snapshot's `actions`
map. Use `send_message(MumbleMessage::ContextAction(request))` with neither
selector for server, only `channel_id` for channel, or only `session` for user.
The application decides what to do with an invocation.

### Opaque plugin data

Use `send_message(MumbleMessage::PluginDataTransmission(packet))` with
`receiver_sessions` (1-64 entries), `data_id` (1-100 UTF-8 bytes) and `data`
(1-1024 bytes). These are local policy limits. The server accepts four
valid submissions per session per rolling second and drops excess traffic.
Each distinct listed live session receives `MumbleEvent::PluginDataTransmission`
with the authenticated sender and original ID and bytes, never the audience.
No code runs on receipt. Delivery is not acknowledged.

### Directed text

Use `send_message` with `MumbleMessage::TextMessage` to combine session, channel
and subtree selectors. Recipients are the union of allowed targets, including
eligible listeners, without duplicates or sender echo. An empty room is not
an error. A scoped denial can accompany delivery to other permitted targets.

### Listening without moving

`connection.set_listener(room, Some(0.5)).await?` requests a subscription or
updates its linear gain. Zero resets the adjustment; `None` unsubscribes.
Wait for `UserState` or `PermissionDenied`, not just enqueue success. Roster
entries expose `listening_channels`; only the subscriber receives its
`listening_gains`. Eligible channel text and context 3 audio stop on removal
or loss of `LISTEN` (0x800). Restoring rights does not resubscribe.
`max_listeners_per_channel` and `max_listened_channels_per_user` are optional
server limits (omitted means unlimited, zero disables). Exceeding them gives
`ChannelListenerLimit` or `UserListenerLimit`, respectively.

### Whisper targets

Call `connection.set_voice_target(id, targets).await?` with a vector of
`proto::mumble::voice_target::Target` selectors. IDs 1 through 30 are local
to the sending session. A new vector replaces the previous selection; an
empty vector clears it. Queueing is not a server acknowledgement. Use
`AudioHeader::Target(id)` for audio. Unknown IDs have no audience; 0 means
normal room speech (including permitted links), 31 is loopback.

Direct sessions and channel selectors form a union. `group` filters the
channel audience by current configured group membership; `links` follows
room links and `children` includes descendants. The server checks speaking
and whisper rights, then sends one copy per eligible peer: direct context 2
wins over channel context 1, then listener context 3 with its gain. Register
again after reconnecting, using current session IDs.

### Control frames

Both endpoints limit payloads to `0x7fffff` bytes, excluding the six-byte header.
`MessageEnvelope::to_bytes` returns an error above this limit. After sync,
`MumbleEvent::Unknown` preserves future type numbers and payload bytes.

### Modern discovery

`mumblers::discover(endpoint, timestamp, limit).await` queries one UDP socket
address without login. The result is unauthenticated; the source and opaque
stamp must match. `discovery = false` disables plaintext replies (default on).
Only modern extended requests receive version, non-bot count, capacity and
per-user bandwidth (zero for unspecified limits). Protected pings echo only
the timestamp. Discovery is not a substitute for TLS verification.

### TLS

By default `mumblersd` uses TLS without client authentication. With `client_ca` it requests and verifies optional client certificates; certificate accounts require their enrolled leaf.
Embedded servers can supply a custom client-certificate verifier through rustls.

Clients verify the server chain and hostname by default using OS trust roots on native
builds and Web PKI roots on `wasm32`. The endpoint determines where TCP connects;
`.tls_server_name("voice.test")` overrides only the TLS verification name and SNI.

For a private authority, pass `.trust_roots(vec![root])` on the builder. This **replaces**
the default roots for that connection; an empty or malformed list fails configuration.
Use `.client_identity(chain, key)` for servers requesting a client certificate. The chain
is leaf first. These APIs take owned `CertificateDer<'static>` certificates and a
`PrivateKeyDer<'static>` from `tokio_rustls::rustls::pki_types`. Neither option requires
UDP. Both reject the development-only `.accept_invalid_certs(true)` setting, which
disables certificate and hostname checks.

`.connect_timeout(Duration::from_secs(10))` sets the default ten-second budget for the
whole attempt through `ServerSync`, including resolution, TCP, TLS and authentication.
Partial progress does not restart the clock. Expiry returns `MumbleError::Timeout`;
certificate validation errors return `MumbleError::Tls`. Reconnection is caller-controlled.

### Admission and traffic budgets

Fixed one-second windows admit `attempts_per_second = 128` globally and
`attempts_per_ip = 32` per canonical address before TLS. `tracked_sources = 4096`
(maximum 65536) bounds tracking. A full table refuses unseen sources until
expiry. `auth_failures = 8` credential refusals in a 60-second window suppress
new connections from that address for `auto_ban_secs = 60`. This is in memory,
separate from administrative bans; shared addresses share the budget.

Each session has `control_per_second = 256` (minimum 2 for login) and `admin_per_second = 64`
(the latter includes UserState, tokens, object requests and management).
Excess controls, including tunneled pings, receive PermissionDenied. Audio uses the
existing voice budgets. Unauthenticated discovery defaults to loopback only
(`discovery_loopback_only = true`) and `discovery_per_second = 16` globally;
set `discovery = false` to disable it. Review these settings before upgrades.

### Local supervision

`connection_budget` (default 512, range 1–4096) caps concurrent connection
tasks including pending logins. Set it above `max_users` to leave room for
handshakes. The daemon uses two Tokio workers. The NixOS unit additionally
defaults to 200% CPU, 1 GiB memory, 128 tasks and 2048 file descriptors;
review these limits against measured usage. Outside systemd supply equivalent
limits through the supervisor. These defaults are not capacity guarantees.

On Unix send SIGUSR1 to the daemon for a `mumblers::health` log event with
uptime, active sessions and successful/failed TLS reload counts. No monitoring
socket is opened. Stage the new certificate chain and matching PKCS#8 key at
the configured paths with private permissions; check hostname, expiry and
trust separately. SIGHUP (`systemctl reload mumblersd` for the unit) reloads
TLS files including the client CA, **not** TOML. Check the `reload_tls` audit
result and verify a new trusted login. Parse or key mismatch failure retains
the old configuration; replace invalid files before restarting. Existing
sessions keep their original TLS settings.

For automatic renewal on Unix, enable `services.mumblersd.automaticRenewal`
(default false) or pass `serve --renewal-marker PATH` (rejected on non-Unix).
Before installing anything, the external publisher must verify the exact
candidate with a standard server certificate verifier against the intended
clients' trust roots, server purpose, current time and expected DNS name or
IP. Supply the leaf first and all needed intermediates; do not rely on cached
issuers. Check the matching PKCS#8 key. If verification fails or the intended
trust policy is unknown, do not publish or signal renewal. `client_ca` verifies
client identities; it is not the trust store for the server certificate.

Install the verified chain and key at the TOML paths inside the service
StateDirectory, preserving private permissions and service ownership.
Only after publishing both, update the modification time of `renewed` there
(or the specified marker). The daemon polls every second, not on file writes
alone. Reload acceptance and the health `rotations` counter mean local
validation succeeded, not that clients trust the chain: even a leaf without
a required intermediate may load. Verify a fresh trusted connection. On local
failure `failures` increases and the previous pair stays in memory. Repair the files
and update the marker again. Validity dates are checked at load and at new
handshakes; expired chains cannot serve new logins. Server session resumption
is disabled so handshakes enforce that check. Existing connections survive.
Do not schedule publication concurrently with offline backups.

Embedding applications passing a rustls configuration must use rustls 0.23
and tokio-rustls 0.26. The workspace selects ring and TLS 1.2/1.3. Applications
enabling additional providers should explicitly select a default provider.
The optional audio feature uses opus 0.4; consumers matching its wrapped error
type should align versions.

The Linux-only endurance check owns a private daemon and requires a loopback-only
network namespace. Inside that namespace run `MUMBLERS_TIER=smoke cargo test
--locked --test management bounded_endurance -- --ignored --nocapture`.
The smoke tier uses three clients for three seconds. Separate supervised tiers
`50`, `100`, `250` run one minute each; `soak` runs 50 clients for 24 hours.
The check samples procfs every 200 ms during ramp, waits and recovery. These
are measured peaks only; CPU is unavailable until a full second elapses.
The stop conditions are 768 MiB RSS, 1024 file
descriptors, 200% sampled CPU, or a five-second response deadline. It checks
each session with a fresh reply and exact roster before and after reconnect,
then checks descriptor recovery and a clean login before daemon shutdown.

### Private managed operation (prototype)

Configured-only servers require no database. Embedded users can build with
`--no-default-features` to omit redb. The `managed` feature enables storage
and is included by `server-bin`. A managed directory requested without that
feature fails startup rather than running without its policy.

For managed operation start in a new
0700 service directory, `umask 077`, run `mumblersd config --init` once, and
edit the private `mumblers.toml` **before** starting the daemon. Keep loopback
bindings. Add `managed_directory = "accounts"` and optionally `client_ca =
"clients.pem"` (trusted client CA bundle) before the channel tables. Set a
separate strong `password` in this file for guests. Keep all credentials,
tokens, CA material and TLS keys out of Git and Nix expressions.

While stopped, run `mumblersd bootstrap --name Owner < "$OWNER_PASSWORD_FILE"`
from the same directory. Supply a freshly generated, unique high-entropy
single-line password from a private file (at least 12 bytes), never an argument.
Bootstrap creates a new directory, not an existing one. The protected owner
(ID 0) signs in using that password instead of the guest password. The daemon
stores a salted PBKDF2-HMAC-SHA256 verifier (ring, 600000 rounds). Start with
`mumblersd serve`. Use a verified TLS connection. To enroll a guest presenting
a verified certificate, the owner sends `UserState` with only the target
`session` and `user_id = 0`. The server chooses the ID. Reconnect with the
registered name and same certificate; a name alone never grants authority.
Profiles and eligible last permanent rooms persist. The private directory
contains `managed.redb` (application schema 1, redb 3.1.0). Only one server
or offline writer may open it. Old `directory.pb` directories are incompatible:
keep them with their original executable. Bootstrap at a new path only; there
is no automatic migration or fallback to an empty directory.

For directory management send `MumbleMessage::QueryUsers` with IDs or names;
`MumbleEvent::QueryUsers` returns aligned canonical pairs. Send an empty
`UserList` for registration IDs, names, last login and last channel. An owner
can submit a batch of IDs with new names to rename, or without names to
unregister. ID 0 is protected. A committed unregister disconnects the active
session and removes its routing. It is not a permanent ban. Unless
`registered_only = true` (managed mode only), the former member can reconnect
as a guest without account rights. `allow_anonymous` controls empty names,
not guest access. Enable registered-only access after enrollment.

With `client_ca`, rustls checks the client chain and validity at handshake.
An expired leaf must be replaced, not accepted on name alone. For renewal,
use a private enrollment window, revoke the old registration, enroll the
replacement through the verified guest workflow, then restore registered-only
mode. This creates a new ID: reapply authorized group membership explicitly.
Established TLS connections are not periodically revalidated; revoke to end one.
Use `RUST_LOG=mumblers::audit=info` for structured operation and accepted/denied
fields only. Audit decisions contain no peer names, IPs, tokens or payloads.

Live owner edits use `ChannelState` (omit ID to create under `parent`, supply
ID for a delta), `links_add` / `links_remove`, and `ChannelRemove` for leaves.
Temporary creation moves the creator; temporary rooms cannot have children or
links and expire when empty. The live tree admits 1000 rooms including root
and 32 levels below it. `ServerConfig` accepts partial text/image length,
HTML and maximum user updates. The first managed startup seeds these values,
permanent rooms, links, default room and numeric permission rules from valid
TOML. Later starts use the database for those fields, even after TOML changes.
Keep the seed configuration internally valid. Bindings, TLS files, passwords,
token-to-group mappings, admission and media safety limits still come from
startup configuration. `noenter` and `silent` follow the original seed paths;
keep those paths present to retain those constraints after a live rename.
Sessions, temporary rooms, active memberships, listeners, voice targets and
packet statistics are not restored.

Query `MumbleMessage::Acl` with a channel ID and `query: Some(true)`.
The owner or a holder of Write (1) there can replace local groups and rules.
Use registered IDs, group names, `all` or `auth`; omit inherited entries and
read-only inherited members when writing. Rules apply independently here and
to descendants. Changes flush permissions and refresh entry and listening
rights. Permanent rooms retain their ACL inheritance, groups and registered
membership. Data changes commit before successful control notifications.
Managed writes are serialized; a dedicated native worker owns redb. Media
reads use in-memory state, not the database.

Managed moderation uses `UserRemove` with a target session and optional reason.
A kick (root permission 0x10000) permits re-entry. Baseline `ban: Some(true)`
requires Ban (0x20000) and blocks the peer address **and** any presented leaf
fingerprint; consider shared addresses before banning. `BanList` with `query`
true returns active bans. Otherwise it replaces the list atomically. Use
16-byte IPv6 addresses (IPv4 mapped), prefix lengths 0–128, UTC start times
like `2026-01-01T00:00:00Z`, and durations in seconds (0 = permanent).
Bans survive restart. Configured-only operation has no managed ban list.

Request `UserStats` by session. `stats_only: Some(true)` omits identity,
certificates, address and static details. A moderator may inspect those
limited counters in scope. Full responses are restricted to self or owner.
`from_client` is measured locally by the server; `from_server` and ping
moments come from the peer's Ping, not an independent measurement. No rolling
window is implied by an absent `rolling_stats`.

Stock 1.5.939 is the default. Only enable `docs_extensions = true` for a
known newer-docs deployment. This permits `paused_admission = true` (raw
Reject 9) and `messages::BanSelectors::request` for certificate and/or IP
selection. It does not negotiate support with other software. Never send a
selective request to an unknown server. The baseline Rust server refuses
selectors instead of applying a combined ban. A certificate-only list entry
has an empty address. Rolling statistics, if sent by a newer peer, retain
their independent window and counts; this daemon sends baseline counters.

On NixOS set `services.mumblersd.privateConfigFile` to an absolute **string**
path outside the store, not a Nix path literal. Leave `openFirewall` false.
The unit imports the private file as a systemd credential on each start; this
mode skips automatic key generation. Provision the same certs, key, CA and
bootstrapped directory relative to the service StateDirectory (`mumblersd`),
accessible only to the service. Never put secrets in `settings`.

#### Offline backup and restore (schema 1)

1. Stop the service and wait for clean exit. Do not copy a running database.
2. Save `managed.redb`, the private source TOML, TLS key, certificate and trust
   bundle as one encrypted backup. For both manual and scheduled bundles,
   record schema 1, the matching executable revision and the ciphertext SHA-256
   in a separate trusted record keyed by bundle name. Neither tool records
   this provenance for you. Protect it and the backup like the originals.
3. For owner rotation use the same bootstrap command with `--rotate` and new
   private input while stopped. Change guest secrets in the source TOML.
4. For restore or rollback, verify the external record, stage a separate private
   directory with the matching executable and complete snapshot, and restore
   ownership (0700 directory, 0600 files). Never bootstrap over existing data.
   Check the TLS identity, owner login, room permissions and an enrolled
   profile on loopback before reopening access. An older backup also rolls
   back credential rotations, bans and ACLs; reconcile them first.

#### Encrypted offline tooling

On Linux use Python 3.11+ and age (`nix shell --inputs-from . nixpkgs#age`).
Use an external recipient list for encryption and a protected identity file
for decryption; pass only filenames. With the daemon stopped and no concurrent
configuration edits, run `python3 tools/managed_backup.py backup SERVICE_DIR
BACKUP.age RECIPIENTS_FILE`. The directory must contain `mumblers.toml` with
relative managed and TLS paths. The utility takes an exclusive database lock
and streams the TOML, TLS files and database into age without a plaintext tar.
It requires private regular files. Keep output outside the service directory
on a filesystem supporting hard links. Only complete, synced ciphertext is
linked at the requested name; existing files are never replaced.

Run `python3 tools/managed_backup.py restore BACKUP.age NEW_DIR IDENTITY_FILE`
under a private parent. Only a fresh directory is accepted; decryption must
finish before publication. Use a trusted backup source and verify the external
checksum and executable revision. The bundle does not capture environment
overrides or systemd settings. Reapply those separately. Use the offline
procedure above to test and switch over. Do not start a second production unit.

The restore CLI unwinds its private staging directory and reaps age on TERM,
INT or HUP. After SIGKILL, a crash or power loss, assume plaintext may remain.
Keep the parent private, confirm the restore and child have stopped, identify
that operation's `.mumblers-restore-*` directory by ownership and contents,
and remove only that verified staging directory before retrying. Never sweep
other jobs' directories. If publication already completed, verify the result.

#### Scheduled downtime (NixOS, opt-in)

`services.mumblersd.backup.enable = true` requires `privateConfigFile` and
`backup.recipientsFile`, both absolute runtime path strings outside the store.
Only the public age recipients list is loaded into the backup unit. Keep the
private decryption identity offline. `backup.calendar` defaults to `daily`;
the persistent systemd timer can catch up after boot. `backup.keep` defaults
to seven successful bundles (1–365) in `/var/lib/mumblersd-backups`.

**Every active backup disconnects clients.** The oneshot stops the service,
locks the database, encrypts the staged TOML and its relative files, then
starts the service if previously active. The Linux `Type=notify` unit waits
for TLS, storage and TCP/UDP startup before reporting ready. Failed startup
blocks publication and pruning. `ExecStopPost` retries a pending restart;
if that fails the runtime marker survives subsequent jobs until recovery or
reboot. Repair the cause and verify service readiness before retrying the job.
An inactive unit stays inactive. Only successful bundles replace old ones. Inspect `mumblersd-backup.service` and the daemon
journal for errors; a failed service start still requires operator recovery.
The timer is not a guarantee against a host outage. Use an external protected
copy for disaster recovery. Before enabling, verify that `/var/lib/mumblersd`
contains the private staged `mumblers.toml` and all matching relative files
(mode 0600, including certificates). Restore offline to a fresh directory as
above. Restore the TOML to the external `privateConfigFile` source as well;
the unit stages that source again on each start. Restore the other files
under StateDirectory with their original ownership. Do not mix generations.

#### Storage portability

The `mumblers-storage` crate contains the redb schema and transaction code.
Use `nix develop .#wasm -c cargo build --locked -p mumblers-storage --target wasm32-unknown-unknown`
for the storage-only build. `cargo test --locked -p mumblers-storage` exercises
native memory backends, including aborted and failed transactions. This is
not a browser filesystem, browser runtime test or a WASM server.

### Voice: raw packets and PCM

Subscribe with `connection.subscribe_events()` before sending. Use `send_audio`
with an Opus-bearing `VoicePacket` (`AudioHeader::Target(0)` for room speech).
`MumbleEvent::UdpAudio` reports raw packets on either UDP or the TLS tunnel;
these are arrival observations, not ordered playout. Inspect `sender_session`
and `AudioHeader::Context` on receipt. Enable UDP with `.enable_udp(true)`;
current probe echoes select UDP and a lost path falls back to TLS. Submission
is not delivery. Handle `Disconnected` and choose when to reconnect.

With `--features audio`, feed `AudioEncoder::new(0)` mono 48 kHz `i16` PCM,
`frame_size()` samples every 20 ms. Send each `encode_frame` result; use
`finish_frame` instead for the final frame. Consume `MumbleEvent::AudioChunk`
per session for ordered PCM, timing, position, gain and terminal status. Handle
broadcast lag explicitly. No physical audio device is required.

### Independent voice fixture

`cargo test --locked --features audio --test interop_voice` runs Rust controls,
not stock acceptance. The independent profile requires Linux with unprivileged
network namespaces, `unshare`, `ip`, Python 3.11+ with SQLite, OpenSSL, Opus,
PulseAudio (`pacat`, `pactl`, pipe source and null sink), and unmodified Mumble
and Murmur **1.5.939**. It uses private loopback, disposable TLS identities,
virtual generated sources and separate playback monitors. Allow several GiB
under `/tmp`. From the repository root:

```sh
export VOICE_EVIDENCE=$(mktemp -d)
nix develop -c nix shell nixpkgs#murmur nixpkgs#mumble nixpkgs#pulseaudio -c python3 tests/voice_stock.py --long
```

Use a new empty directory per run. `--exercise` is only a ten-second smoke
check. `--long` starts both 30-minute paths after the clean controls. Inspect
`build.txt`, per-path `events.log`, SHA-256 manifests and s16le mono 48 kHz
recordings even on failure. Scheduled inputs concatenate five-second blocks;
Alice's pauses are identified in the submission timeline. Check the recovery
deadlines, route observations, control replies, isolation and marker scores
against the V8 design before claiming acceptance. Missing evidence, a skipped
profile or a passing smoke test is not a pass.

### Server configuration

`mumblersd config --init` creates a loopback-only TOML configuration and TLS
identity (0600 on Unix). Use `--force` only to replace both. `mumblersd config`
shows the effective configuration with the password and key path redacted.
`ServerConfig::from_toml_str` and the daemon apply defaults, TOML, then explicit
`MUMBLE_` overrides (uppercase field names, e.g. `MUMBLE_BIND_PORT`). Invalid
settings are errors. Supply TLS directly to the library; daemon certificate and
key paths are relative to the selected file. Use `Root` or `/` for the root and
absolute paths like `/Games/Lobby` for ambiguous channel names.

`serve()` returns only after both sockets bind. Inspect `local_addr()` for TCP and
`udp_addr()` for UDP. Both default to port 64738. Zero UDP follows the actual TCP
port, including when both are zero. Stock clients expect one shared port.

Pending connections are limited to `max_pending = 64` globally and
`max_pending_per_ip = 8` per IP. `handshake_timeout_secs = 30` covers TLS
and login together. Excess sockets close without admission. These limits are
independent of authenticated `max_users` and `idle_timeout_secs`.

Usernames retain their UTF-8 spelling; uniqueness folds ASCII case only. Empty
usernames request a unique guest name if `allow_anonymous` is enabled. Guests,
bots and regular clients share password and capacity rules. The client returns
`MumbleError::Rejected { code, reason }` with the original optional numeric
code, including future codes. No name or capacity is held after failed login.

### Channel permissions

Self-deaf implies self-mute. Administrative mute, deaf, suppression and priority
require `MODERATE` (16); moving another participant requires `MOVE` (32)
in both rooms. Self changes cannot remove administrative restrictions.
`recording_allowed` controls recording starts; peers see status and a notice.

Configure `groups` as a map from group names to arrays of secret access tokens.
`[[permissions]]` entries specify an exact `channel` path, optional `group`, and
numeric `allow` and `deny` masks. Matching rules run in order, starting from
`0xb0e` (Traverse, Enter, Speak, Whisper, Text and Listen). Text is `0x200`
(512), not MakeTempChannel `0x400` (1024). Replace the old text bit in
explicit allow and deny masks before upgrading. Configured rules containing
`0x400` are rejected, not remapped. Deny Enter (`4`) to
everyone first, then allow it for a group to restrict a room. `noenter` and
`silent` take precedence. Usernames, bot type and client-supplied permission
masks do not confer rights. Unsupported permission bits fail configuration.

Use `query_permissions(id)` for the current channel mask. `replace_tokens`
replaces session grants, including clearing them with an empty list. A flush
invalidates cached masks and refetches root, membership and queried rooms.
`UserState.temporary_access_tokens` apply to that move only.

### Shutdown

`shutdown()` requests stop. `wait().await` observes runtime failure or completion;
`stop().await` does both and is repeatable. Completion releases both bound ports
and terminates pending logins and active sessions. `mumblersd` waits for the same
completion on Ctrl-C or Unix SIGTERM and exits unsuccessfully on runtime failure.

### Minimal Server

```rust
use mumblers::server::{MumbleServer, ServerConfig};
use rcgen::generate_simple_self_signed;
use std::sync::Arc;
use tokio_rustls::rustls;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cfg = ServerConfig::default();
    let cert = generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.serialize_private_key_der().into());
    let cert_der = rustls::pki_types::CertificateDer::from(cert.serialize_der()?);
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key)?;
    let server = MumbleServer::new(cfg, Arc::new(tls));
    let shutdown = server.serve().await?;
    tokio::signal::ctrl_c().await?;
    shutdown.stop().await?;
    Ok(())
}
```



## Server (mumblersd)

Generate a default config and self-signed certs:

```bash
mumblersd config --init
```

Inspect the effective config (redacted):

```bash
mumblersd config
```

Start the server:

```bash
mumblersd serve --config mumblers.toml
```

### Private server and crate walkthrough

Start in a new owner-only directory with `umask 077` and run `mumblersd config
--init` once. The generated identity is for `localhost`. For other names use a
matching certificate and key. Keep the key and TOML private; give friends only
the public trust material over a trusted channel. For example, replace the TOML
contents (not the identity files) with the following, changing the placeholder
password before starting:

```toml
bind_host = "127.0.0.1"
bind_port = 64738
udp_bind_port = 0
certificate = "certs/mumblers.crt"
private_key = "certs/mumblers.key"
# Set password privately at deployment time, not in source control.
allow_anonymous = true
default_channel = "Root"

[[channels]]
name = "Lobby"

[[channels]]
name = "Staff"

[[permissions]]
channel = "/Staff"
deny = 4
```

Run `mumblersd serve --config mumblers.toml`. Loopback is local only; for a
private network select a reachable interface and the corresponding TLS name.
In Mumble, verify the certificate, supply a name and the shared password, then
join Lobby. Staff denies Enter, not other permissions. Guest naming does not
bypass the password, and knowing it does not grant management rights.

For the crate, extend the minimal client builder with `.port(64738)`,
`.password(secret)` and `.trust_roots(vec![root])` as described under TLS.
For loopback use `127.0.0.1` with `.tls_server_name("localhost")`. After
`connect`, look up Lobby and Staff in the snapshot, release the channel lock,
then submit and await each move separately. Expect `Observed` then `Refused`
with Enter (4); membership stays in Lobby. Use `send_private_message` with a
current session ID and check the recipient's `TextMessage` event. Close and
reconnect explicitly, rebuilding the roster. See `tests/interop_session.rs`.

To update, stop the daemon and wait for success. Replace only the executable,
then start it with the same private file, keys and overrides. Do not initialize
again. Verify the same certificate, password and room rules with a fresh login.
The configured server requires no account database and keeps no live sessions.

### Independent session fixture

On Linux use Python 3.11+ with SQLite, OpenSSL, unprivileged user/network
namespaces (`unshare`, `ip`), Opus, Xvfb, xdotool, xclip and unmodified English
Mumble and Murmur **1.5.939**. With matching packages available:

```sh
nix develop -c nix shell nixpkgs#mumble nixpkgs#murmur nixpkgs#openssl nixpkgs#xorg.xorgserver nixpkgs#xdotool nixpkgs#xclip -c python3 -B tests/session_stock.py
```

The runner uses private loopback, disposable credentials and an authenticated
virtual display. It provisions only a new stock Murmur database and desktop
profile. It checks the Rust client against Murmur and drives the real desktop
against `mumblersd`, checking UI output and a separate observer. The update
check swaps distinct default and audio-enabled builds of the same source, not
historical releases. Passing ordinary Cargo tests alone is not stock evidence.
The desktop check depends on the default English layout and shortcuts.

## Running via Nix

Local checkout (default app):

```bash
nix run . -- config --init
nix run . -- serve --config mumblers.toml
```

Remote (replace owner/repo):

```bash
nix run github:zatevakhin/mumblers -- config --init
nix run github:zatevakhin/mumblers -- serve --config mumblers.toml
```

## NixOS Service

This repo exposes a NixOS module at `nixosModules.mumblersd`.

Example flake-based NixOS config:

```nix
{
  inputs.mumblers.url = "github:zatevakhin/mumblers";

  outputs = { self, nixpkgs, mumblers, ... }:
  let
    system = "x86_64-linux";
  in {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      inherit system;
      modules = [
        mumblers.nixosModules.mumblersd
        ({ pkgs, ... }: {
          services.mumblersd.enable = true;
          services.mumblersd.openFirewall = true;

          # Fully declarative config (written to the service StateDirectory).
          services.mumblersd.settings = {
            bind_host = "0.0.0.0";
            bind_port = 64738;
            udp_bind_port = 64738;
            server_name = "mumblers";
            allow_anonymous = true;
          };
        })
      ];
    };
  };
}
```

## Examples

The `connect` example is a local self-signed development stub with a fixed loopback host and no
command-line arguments:

```bash
cargo run --example connect
```

For a normal server, use the secure-by-default client configuration shown above. Audio features
are behind the `audio` feature flag. These record and playback demos also disable
certificate verification; use them only on disposable local fixtures:

```bash
cargo run --features audio --example record -- --host 127.0.0.1 --timeout 10

cargo run --features audio --example playback -- --host 127.0.0.1 --file audio.wav
```

## Releases

The manual release process is documented in [RELEASE.md](RELEASE.md).

## License

MIT License - see [LICENSE](LICENSE) file for details.
