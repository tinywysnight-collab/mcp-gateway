# Tasks

## 1. Protect shared MCP sessions

- [x] 1.1 Fix #3 and verify two equally authorized users receive their own private resource results, distinct upstream reads and unchanged cache hints.

## 2. Preserve validated discovery state

- [x] 2.1 Fix #4 and test interrupted OpenAPI and paged MCP transfers, original stale expiry, complete invalid documents and HTTP 403 eviction.

## 3. Support client continuations

- [x] 3.1 Fix #5 and test both tool and resource confirmations, authenticated rounds, sensitive input exclusion and single-send errors on both older protocol versions.

## 4. Refresh changed services

- [x] 4.1 Fix #6 and test an additive rollout with continuous access to old APIs, a live address switch with a one-minute poll, removal of stale gauges and no discovery wakeup on group-only or invalid edits.

## 5. Align service deadlines

- [x] 5.1 Fix #7, assert the business listener covers the maximum forwarding deadline, and verify a 46-second mutual TLS response completes under a 60-second client deadline.

## 6. Verify integration

- [ ] 6.1 Run strict change validation, independent permission metadata tests, race tests for the reviewed packages and multi-process end-to-end tests. Verify Helm rendering and alert rule tests.
