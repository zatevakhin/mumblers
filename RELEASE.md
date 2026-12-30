# Release Runbook

This runbook describes the manual crates.io release process for `mumblers` version `0.2.7`.
Implementation work must not publish, tag, push, log in, or configure secrets without explicit
authorization. Updating the release PR does not authorize merging, tagging, or publication.

## Release Changes

- TLS certificate verification is enabled by default using platform trust roots. Self-signed
  development servers require an explicit `accept_invalid_certs(true)` opt-out.
- Audio receive ordering, stream termination, inactivity resets, and UDP cryptographic-state
  handling include reliability fixes since `v0.2.6`.
- Test servers use OS-assigned ports and CI checks each supported feature configuration.
- The client and server remain experimental. Server admission/resource hardening, automatic
  reconnect, and automatic UDP-to-TCP fallback are not implemented; do not expose the server
  as a hardened public service.

## CI Graph

Normal Rust CI exposes these branch-protection candidates: `rust / format` and `rust / clippy`
run independently, then `rust / no-default-features` -> `rust / test-default` ->
`rust / test-all-features` -> `rust / docs` -> `rust / package`. Tests intentionally run in
that minimal-to-maximum sequence.

Normal Nix CI is strictly sequential: `nix / nix-format` -> `nix / nix-check` ->
`nix / nix-build`. Nix jobs use GitHub Actions caching explicitly, without requiring FlakeHub
registration or credentials.

`Crates.io release` is dispatch-only. `release / verify-tag` requires a tag named for Cargo
package version `0.2.7` and verifies that `crates-io-release` exists with at least one required
reviewer. A missing or unprotected environment fails verification, including `publish=false`;
an `environment:` declaration alone does not establish approval protection. It starts independent
`release / format`, `release / clippy`, and `release / nix-format` jobs. The Rust chain is `release / no-default-features` ->
`release / test-default` -> `release / test-all-features` -> `release / docs` ->
`release / package` -> `release / publish-dry-run`; the Nix chain is `release / nix-check` ->
`release / nix-build`. Both join at `release / ready`. `release / publish` runs only when the
boolean `publish` input is true and the `crates-io-release` protected environment is approved.

## Release

1. Prepare the `0.2.7` version, documentation, TLS changes, and CI/release workflow changes.
2. Run source validation while preparing the patch, preserving the Rust and Nix order:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --locked --all-features --all-targets -- -D warnings
   cargo check --locked --no-default-features --lib --examples
   cargo test --locked
   cargo test --locked --all-features --all-targets
   RUSTDOCFLAGS="-D warnings" cargo doc --locked --all-features --no-deps
   nix run nixpkgs#alejandra -- --check .
   nix flake check
   nix build .#mumblersd
   rm -f result
   ```
3. Commit the complete release preparation. Do not use `--allow-dirty` as final release evidence.
4. From the clean committed release tree, run the package and publish dry-run checks:
   ```bash
   cargo package --locked --list
   cargo package --locked
   cargo publish --dry-run --locked
   ```
   Inspect the package list for `stuff/`, secrets, certificates, `.git`, `target`, and test media.
5. Confirm `Cargo.toml` and `Cargo.lock` report version `0.2.7`. Verify the intended crates.io
   account can publish and version `0.2.7` is unused. If the crate already exists, confirm that
   account is an owner; for an initial publication, confirm the name is available and the token
   permits creating `mumblers`. A successful dry run does not prove registry authorization.
6. Configure the `crates-io-release` GitHub environment with at least one required reviewer and
   set its `CRATES_IO_TOKEN` secret. Keep the token environment-scoped, not a repository secret;
   enter it through GitHub settings or `gh secret set`, never in chat, logs, or tracked files.
   Confirm the token permits publishing `mumblers` version `0.2.7` and has not expired. The
   workflow exposes it only to `release / publish`. With a sole maintainer as reviewer, do not
   enable prevention of self-review unless another authorized reviewer can approve.
7. After the release PR's Rust and Nix CI passes and merge approval is granted, squash-merge it
   into `main` without creating a merge commit. Verify the landed commit and wait for all Rust
   and Nix CI graph jobs on `main` to pass.
8. Create and push a new `v0.2.7` tag from the verified release commit. Do not reuse or move the
   existing `v0.2.6` tag.
9. In GitHub Actions, manually dispatch `Crates.io release` from `v0.2.7` with `publish=false`.
   Confirm every granular verification job passes, `release / ready` completes, and
   `release / publish` is skipped before any publishing approval.
10. Dispatch the same workflow from the same tag with `publish=true`, then approve the
    `crates-io-release` environment. Only that approval-gated job runs `cargo publish --locked`.
11. Verify the published `0.2.7` crate on crates.io and its generated documentation on docs.rs.

## Recovery

Crates.io versions are immutable. If verification or publication is rejected, fix the cause,
bump to a new unused version, update the tag/version checks, and repeat the full process. If an
artifact is accidentally published, do not overwrite or retag it; assess whether it should be
yanked, document the issue, and publish a corrected new version.
