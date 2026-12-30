## Why

This change covers bounded defensive controls, explicit access lifecycle and private operational verification for the prototype.

## What Changes

Limit admission, authentication failures, control traffic and discovery. Revoke active enrolled identities. Support resource accounting, recovery, local monitoring, certificate operations and independent acceptance.

## Non-goals

No public deployment, protocol crypto changes, remote traffic generation, web integration or claims about public readiness.

## Capabilities

### New Capabilities

- `defensive-operation`: bounded operation and recovery.

## Impact

Server and daemon settings, repository NixOS module, private test fixtures and operator documentation. Keep configured-only and managed modes, including portable storage.
