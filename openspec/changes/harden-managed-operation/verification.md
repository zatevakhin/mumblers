# Defensive prototype evidence, 2026-12-28 UTC

Historical prototype verification, before fixture cleanup. Local and private Git-flake build manifests agreed: 76 files, SHA-256 `4675ba3751831d63617ad2f0c13283d3b52c2b3f1e520eb2618e58f6c9725a5c`.

```sh
git ls-files -z -- Cargo.toml Cargo.lock flake.nix flake.lock rust-toolchain.toml build.rs src examples tests proto nix README.md LICENSE storage tools/managed_backup.py | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum
```

Cargo.lock `165574ed6fc4309c6ca38025d5240820071bedaaafc8566d8218ffbb20ccc8d2`; flake.lock `cde6d025310805ec1dda72b9f561250d7d8c936b9736a689073c36b8e0601fb9`.

## Functional verification

Fresh private Git flake, three CPU jobs, `cargo fetch --locked` before offline compilation. Runtime tests used loopback-only namespaces and unset MUMBLE_TEST_HOST.

- The original directory test failed to observe active removal. The updated daemon disconnected the member and refused guest re-entry in registered-only mode. Expired and renewed synthetic certificate tests passed.
- Mismatched TLS files initially produced BadSignature on the next login. Pair validation before publication preserved the previous identity; valid rotation and established connections passed.
- `cargo test --locked --offline --no-fail-fast`: 229 passed, 0 failed, 5 ignored. `cargo test --locked --offline --all-features --all-targets --no-fail-fast`: 269 passed, 0 failed, 10 ignored. Stock checks were not run.
- `cargo test --locked --offline -p mumblers-storage`: 3 passed including StorageFull and aborted transaction recovery. `cargo fmt --all --check`, strict workspace all-feature/all-target Clippy and minimal library Clippy passed. Minimal and managed-only library builds passed.
- `nix develop --offline .#wasm -c cargo build --offline --locked -p mumblers-storage --target wasm32-unknown-unknown` passed. Ephemeral rlib SHA-256 `ba5bdaeeff782c5d2c7da304dc5b46acfb6eb4bc82770fdc5ddc5c82de3ace60`. No browser execution.
- `cargo test --offline --locked --test management encrypted_restore -- --ignored` passed using age 1.2.1, disposable identity, stopped daemon, truncated bundle refusal and restored trusted logins. NixOS resource and credential settings evaluated in both modes; no activation.
- `MUMBLERS_TIER=smoke cargo test --offline --locked --test management bounded_endurance -- --ignored --nocapture`: three sessions, three seconds, peak sampled RSS 18112 KiB, 15 descriptors, CPU 0% at sample resolution, max response 40 ms, reconnect and cleanup passed. This does not certify capacity or endurance.

## Published advisory check: nonzero

cargo-audit 0.21.2 could not parse CVSS 4.0. cargo-audit 0.22.2 `cargo audit --no-fetch --json` used RustSec `9cf119a0fb78a6366f6b65fe71e6a8bdee3d52e8` (2026-12-28 10:43:30 UTC, same day), 1695 notices, all 183 lockfile dependencies, no platform exclusions or ignores. Exit 1: 24 matches; also 2 unmaintained and 4 unsound warnings. Raw temporary JSON SHA-256 `558a9ba9387e27220b6efdbf416ae58f03bc2da467771ffa3b1af0d22326f9df`.

- aws-lc-sys 0.32.3: 5; bytes 1.10.1: 1; time 0.3.44: 1; webpki-roots 1.0.9: 1.
- rustls 0.22.4: 2; rustls 0.23.34: 4; rustls-webpki 0.102.8 and 0.103.8: 5 each.
- Distinct RustSec 2026 IDs: 0007, 0009, 0044, 0045, 0046, 0047, 0048, 0049, 0098, 0099, 0104, 0346, 0348, 0349, 0381, 0382. This is published metadata matching only, not reachability analysis or remediation.

Pending: separately supervised tiers and 24-hour soak, independent review, official desktop checks. No public readiness or deployment claim.

## Follow-up, 2026-12-28 20:24 UTC

Earlier prototype verification. Local and private Git-flake 78-file manifests matched: `0caf760e0c99aafdc53f9ab8a2596e16b1136dbacc523118d1f82de58b839239` (use the earlier manifest command with `tools` instead of `tools/managed_backup.py`). Cargo.toml SHA-256 `07fc4d829eceed278370d9fa60b19c608acb2bef40a304fc217b7ca81c00cc2d`; Cargo.lock `91e6394efbb4ce78f5de0e538ece57c2388e24ecee21828455431cf42a271ac5`. Flake lock unchanged.

- cargo-audit 0.22.2 `cargo audit --no-fetch --json`, same-day RustSec 9cf119a0fb78a6366f6b65fe71e6a8bdee3d52e8 (10:43:30 UTC, 1695 published notices). No ignores or platform filters. Before: 24 matches and six warnings; final exit 0, 177 dependencies, zero matches or warnings. Report SHA-256 `f7a8db9c1b0663e36240668d0454cee09a0d432eceb23406020057c1329c6fae`. Dependency metadata only, not public readiness.
- Rustls 0.23.47, tokio-rustls 0.26.6 (ring), opus 0.4.0, redb 3.1.0 unchanged. Hostname refusal now has structured context. Workspace clients and examples compiled; no downstream checkout built.
- `cargo fetch --locked` before offline checks. Original cargo test flags and isolated execution as above. Default: 229 passed, 0 failed, 5 ignored. All features/all targets: first run 268 passed, 1 failed, 10 ignored (rust_only_clean_control: repeated or backwards input); isolated rerun passed, complete rerun with `-- --test-threads=1` 269 passed, 0 failed, 10 ignored. Timing cause not established. No threshold changes.
- Storage 3 passed; minimal and managed-only builds, wasm32-unknown-unknown storage build, workspace format and strict all-feature/all-target Clippy passed.
- Focused management `encrypted_restore -- --ignored` and `reload_and_health` passed. The former exercises a disposable daemon with staged TOML, age, bounded retention, missing recipients, restart safeguard, inactive state and restored logins. Its control callback substitutes for systemd; the first run surfaced BrokenPipe on missing recipients and the test now handles that failure. Reload covers expired, missing, mismatched and valid replacements plus existing clients. Evaluated disabled/enabled NixOS units without activation. No full tiers, soak, stock or independent acceptance attempted.

## Cancellation and session coverage follow-up, 2026-12-28 UTC

Earlier prototype verification; the matching 78-file export including updated README has SHA-256 `2b9d9935ab59b2c22e74ee0b7ae80d3f95ed5c3efb2004f9b1f48cf667407442` (same command as previous follow-up).

- Held the managed writer request until after aborting the login waiter. Red: committed login not published. Green: last-seen published, no ghost session, next guest confirmation and owner profile edit survived reopen. The initial wider run stalled on configured-only shutdown with a held roster lock. Stopped the isolated test; skipping the storage barrier when no store exists restored the original shutdown regression.
- Red: tunnel bypass, invalid one-message login budget, missing TLS audit and generic registration refusal. Green: timed control budget including tunneled ping and separate audio; minimum and default login; TLS and unavailable-store refusal event counts; pre-restart guest reconnect without old-session delivery. Focused library, voice, management and handshake run: 126 passed, 2 ignored.
- `MUMBLERS_TIER=smoke cargo test --offline --locked --test management -- --ignored --nocapture --test-threads=1 bounded_endurance resource_stop_cleanup`: both passed. Three clients, four exact-roster and fresh-response rounds, 3350 ms monotonic hold, max reply 41 ms, replacement verified. 19 samples, observed maxima 18488 KiB RSS, 15 descriptors, 0% CPU at measured resolution. Live-daemon cleanup 13 to 13 descriptors, empty prior roster. Synthetic 1 KiB stop test sampled once, CPU unavailable. Both children reaped and fixture directories removed. These are sampled values, not capacity evidence.
- Locked offline Git flake and private loopback. `cargo test --locked --offline --no-fail-fast`: 231 passed, 6 ignored. All features/all targets with `-- --test-threads=1`: 271 passed, 11 ignored. Both zero failures. Minimal build, strict minimal and workspace all-feature/all-target Clippy and format passed. Full tiers, soak, independent review and stock checks remain pending.

## Operations corrections, 2026-12-28 UTC

Before fixture cleanup. The 78-file manifest command above (use `tools` rather than one script) matched locally and on the private Git flake: SHA-256 `e5fc3b369202009d9cc7bfab01a35839b56967a12733b7d45b7f1e2124b1e213`. Cargo.toml and Cargo.lock unchanged from the 20:24 pins; flake.lock unchanged (`cde6d025310805ec1dda72b9f561250d7d8c936b9736a689073c36b8e0601fb9`). No new advisory check or independent review claim.

- Private HOME, Cargo cache and target, three jobs, `cargo fetch --locked` then locked offline checks. Disposable identities, loopback-only network namespace. `cargo test --offline --locked --test management -- --include-ignored encrypted_restore reload_and_health`: 2 passed.
- The old daemon timed out waiting for readiness. Linux now sends READY=1 following TLS, managed state and both binds. A private notification socket and blocking supervisor fixture exercised real startup, occupied UDP after stop, failure without publication or pruning, pending recovery, restart, encryption failure, retention and previously inactive state. NixOS evaluation passed with automation off and on (notify/main, marker argument, backup presence and recovery settings); no live systemd activation. Readiness is not a continuous availability guarantee.
- Injected fsync failure previously left an output file. Staged age 1.2.1 ciphertext now publishes by no-replace link; failure, retry and unchanged existing output passed. TERM during partial decryption removed private staging and reaped age without touching an unrelated directory. No SIGKILL or crash cleanup guarantee. Restored owner and certificate registration ID worked and registered-only policy denied a guest. Schema 1 unchanged; external trusted provenance is operator-managed.
- A valid matching leaf alone started but did not satisfy a client trusting the disposable server root. Publisher-side rustls WebPKI rejected missing intermediate and wrong hostname before marker publication. Full chain allowed a new trusted login; old pin failed, existing clients answered. Local health rotations/failures progressed 0/0, 0/3 (expired, missing file, mismatch), 1/3. Client trust remains external, unrelated to client_ca. Non-Unix early marker refusal has a target-gated regression, not executed on Linux.
- First parallel `cargo test --offline --locked --no-fail-fast`: 231 passed, 6 ignored; adding `--all-features --all-targets`: 271 passed, 11 ignored. Both zero failures. Integration voice 19/20 passed respectively (all cases in each build); `rust_only_clean_control` passed without scoring changes. Storage 3 passed; minimal and managed-only library builds, storage wasm32-unknown-unknown, `cargo fmt --all --check` and `cargo clippy --locked --offline --workspace --all-features --all-targets -- -D warnings` passed. No endurance tiers, soak or stock runs. Separate review evidence and acceptance gates remain pending.
