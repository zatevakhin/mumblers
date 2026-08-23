# Release Runbook

This runbook describes the manual crates.io release process for `mumblers` version `0.2.7`.
Implementation work must not publish, tag, push, log in, or configure secrets.

## CI Graph

Normal Rust CI exposes these branch-protection candidates: `rust / format` and `rust / clippy`
run independently, then `rust / no-default-features` -> `rust / test-default` ->
`rust / test-all-features` -> `rust / docs` -> `rust / package`. Tests intentionally run in
that minimal-to-maximum sequence.

Normal Nix CI is strictly sequential: `nix / nix-format` -> `nix / nix-check` ->
`nix / nix-build`.

`Crates.io release` is dispatch-only. `release / verify-tag` requires a tag named for Cargo
package version `0.2.7`. It starts independent `release / format`, `release / clippy`, and
`release / nix-format` jobs. The Rust chain is `release / no-default-features` ->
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
5. Confirm `Cargo.toml` and `Cargo.lock` report version `0.2.7`. Manually verify that the crates.io
   `mumblers` name is owned by the intended account, the account can publish, and version `0.2.7`
   is unused.
6. Configure the `crates-io-release` GitHub environment with required reviewers and set its
   `CRATES_IO_TOKEN` secret. The workflow exposes this secret only to `release / publish`.
7. Push the clean release commit to `main` and wait for all Rust and Nix CI graph jobs to pass.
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
