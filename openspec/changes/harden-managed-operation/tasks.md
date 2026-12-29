## 1. Abuse prevention
- [x] 1.1 D1: Implement bounded configurable admission, failed-auth suppression and discovery; test synthetic clocks, capacity and recovery.
- [x] 1.2 D1: Limit ordinary and administrative dispatch with positive sync, control and voice checks.
## 2. Authentication and access
- [x] 2.1 D2: Enforce guest policy and atomic active revocation with owner protection, disconnect and restart tests.
- [x] 2.2 D2: Verify expiry, renewal and redacted authentication, administration and policy audit events.
## 3. Reliability
- [x] 3.1 D3: Bound daemon and service resources; exercise deterministic ENOSPC and interrupted recovery.
- [x] 3.2 D3: Implement bounded private correctness/endurance harness and run short smoke only.
- [ ] 3.3 D3: Verify 50/100/250 legitimate sessions under separate supervision.
- [ ] 3.4 D3: Run the full 24-hour soak under separate supervision.
## 4. Operations
- [x] 4.1 D4: Implement local health and metrics with no listener; evaluate least-privilege NixOS settings without activation.
- [x] 4.2 D4: Implement and verify encrypted stopped backup and offline restore using disposable external keys.
- [x] 4.3 D4: Verify live TLS rotation and last-good retention with established clients.
## 5. Verification
- [x] 5.1 D5: Record locked RustSec advisory check, coverage and database freshness.
- [x] 5.2 D5: Record serial regressions, feature checks, portable storage build and operational instructions.
- [ ] 5.3 D5: Obtain independent review.
- [ ] 5.4 D5: Verify official desktop compatibility separately.
## 6. Follow-up acceptance
- [x] 6.1 D6: Apply supported patches and record dated unfiltered RustSec results including warnings, compatibility and unresolved decisions.
- [x] 6.2 D6: Test opt-in encrypted scheduling, retention, recovery after failure and restore using staged service files.
- [x] 6.3 D6: Test opt-in automatic certificate reload, expiry and incomplete renewal with disposable live sessions; evaluate both NixOS modes without activation.
