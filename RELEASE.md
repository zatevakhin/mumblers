# Release Runbook

This runbook describes the manual crates.io release process for `mumblers` version `0.2.7`.
Implementation work must not publish, tag, push, log in, or configure secrets.

## Release

1. Prepare the `0.2.7` version, documentation, TLS changes, and CI/release workflow changes.
2. Run source validation while preparing the patch:
   ```bash
   cargo fmt --all -- --check
   cargo test --locked
   cargo test --locked --all-features --all-targets
   cargo clippy --locked --all-features --all-targets -- -D warnings
   cargo check --locked --no-default-features --lib --examples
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
   `CRATES_IO_TOKEN` secret. The workflow only exposes this secret to the gated publish job.
7. Push the clean release commit to `main` and wait for the Rust and Nix CI workflows.
8. Create and push a new `v0.2.7` tag from the verified release commit. Do not reuse or move the
   existing `v0.2.6` tag.
9. In GitHub Actions, manually dispatch `Crates.io release` from `v0.2.7` with `publish` unchecked.
   Confirm the verify job passes and the publish job is skipped before any publishing approval.
10. Dispatch the same workflow from the same tag with `publish` checked, then approve the
    `crates-io-release` environment. Only that approval-gated job runs `cargo publish --locked`.
11. Verify the published `0.2.7` crate on crates.io and its generated documentation on docs.rs.

## Recovery

Crates.io versions are immutable. If verification or publication is rejected, fix the cause,
bump to a new unused version, update the tag/version checks, and repeat the full process. If an
artifact is accidentally published, do not overwrite or retag it; assess whether it should be
yanked, document the issue, and publish a corrected new version.
