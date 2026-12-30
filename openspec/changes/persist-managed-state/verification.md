# Managed storage verification, 2026-12-28 UTC

Historical prototype verification, before fixture cleanup. The 74-file source export matched both machines. Recompute the manifest digest from the checkout with:

```sh
git ls-files -z -- Cargo.toml Cargo.lock flake.nix flake.lock rust-toolchain.toml build.rs src examples tests proto nix README.md LICENSE storage | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum
```

- Source manifest SHA-256: `260abbb732026abc42d35ad1d5f462a48b7dcdb5c5150e948d2fb958a32bbc54`.
- Cargo.lock SHA-256: `3de9d0bedcd9bd93fb8a47e76f992fc90b38e4c81065c00817e3fabb6ec491a8`.
- flake.lock SHA-256: `cde6d025310805ec1dda72b9f561250d7d8c936b9736a689073c36b8e0601fb9`.

## Results

Rust 1.90.0, redb 3.1.0, locked Git flake, three jobs, unset MUMBLE_TEST_HOST. Native tests ran in network namespaces with loopback only.

- `cargo test --locked --offline --test management`: 14 passed. Before integration the redb file was absent; before layout persistence the member returned to root rather than room 2. Regression checks use actual daemon processes, abrupt stop, SIGTERM, recovery, competing writers, refusal with storage missing, and offline rollback. A permission-query barrier observes policy after ServerSync.
- `cargo test --locked --offline -p mumblers-storage`: 3 passed (abort, failed backend write and reopen, unsupported version).
- `cargo test --locked --offline --no-fail-fast`: 224 passed, 0 failed, 3 ignored.
- `cargo test --locked --offline --all-features --all-targets --no-fail-fast`: 264 passed, 0 failed, 8 ignored. Ignored checks require independent stock fixtures, not run here.
- `cargo fmt --all --check` and `cargo clippy --locked --offline --workspace --all-features --all-targets -- -D warnings` passed. Minimal lib build and strict Clippy passed without default features; cargo tree excluded redb. Managed-only lib build also passed.
- `nix develop --offline .#wasm -c cargo build --locked --offline -p mumblers-storage --target wasm32-unknown-unknown` passed. Ephemeral debug rlib SHA-256 `33c042c3e7fd932eeeea6a70c3c3b9bd3edb538979eb6cb0070f6d29672b9a93` (build-specific, not retained). Compilation only, not browser execution.
