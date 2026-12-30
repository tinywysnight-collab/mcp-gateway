# Spec Delta

## ADDED Requirements

### Requirement: Bound concurrent local sign-in password derivations
In local mode the Gateway SHALL enforce a bounded in-process concurrency limit on Argon2id password derivations during `POST /auth/login`. When all concurrency slots are busy, additional sign-in requests SHALL fail fast with HTTP 503 `SERVICE_UNAVAILABLE` in `application/problem+json` with `Cache-Control: no-store` and a matching `X-Trace-Id` without allocating Argon2id memory.

#### Scenario: Shed excess concurrent login attempts without exhausting memory
- **WHEN** incoming `POST /auth/login` requests exceed the configured local sign-in concurrency limit while earlier Argon2id derivations are still running
- **THEN** the excess requests return HTTP 503 with `code: "SERVICE_UNAVAILABLE"`, `Cache-Control: no-store`, matching `X-Trace-Id` and `traceId`, and no access token
- **AND** the Gateway logs a denied access entry without executing Argon2id for the rejected requests or logging any password

#### Scenario: Resume normal sign-in once slots free up
- **WHEN** active Argon2id derivations finish and a valid user sends `POST /auth/login`
- **THEN** the Gateway acquires a slot and returns HTTP 200 with a valid local access token
