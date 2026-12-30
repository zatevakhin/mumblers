## Why

The prototype rewrites a directory per change and loses live policy and permanent channels at restart. This change adds durable managed operation.

## What Changes

Use optional embedded redb with portable typed records, atomic publication and a native private single-writer adapter. Seed once and retain managed edits across restarts.

## Non-goals

No migration of prototype directories, browser runtime, audio or wire changes, external services or deployment activation.

## Capabilities

### New Capabilities

- `managed-storage`: durable state, recovery and portable backend boundary.

## Impact

`managed` becomes optional for embedded Rust servers and enabled by the daemon. Existing CLI operations and Mumble 1.5.939 control messages remain the interface. Test disposable local daemons and an in-memory backend, not external peers.
