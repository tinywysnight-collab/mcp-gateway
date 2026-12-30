# Spec Delta

## MODIFIED Requirements

### Requirement: Local sign-in
In local mode the Gateway SHALL accept an anonymous HTTPS POST only at `/auth/login`. It SHALL check the username and password against an enabled local account and its salted password hash, with no call or fallback to another identity provider. Before issuing a token it SHALL require a fresh verifier that trusts the current signing key.

#### Scenario: E01 Sign in without Entra
- **WHEN** the Gateway starts with `--auth-mode=local` without Entra settings and an enabled user supplies valid credentials while the verifier trusts the signing key and is fresh
- **THEN** it returns HTTP 200 with `Cache-Control: no-store`, `data.accessToken`, `data.tokenType` set to `Bearer`, positive integer `data.expiresIn` in seconds and `meta.traceId`
- **AND** it issues no refresh token and makes no Entra request

#### Scenario: E02 Reject credentials consistently
- **WHEN** the username is unknown, the password is wrong or the account is disabled
- **THEN** each attempt gets the same HTTP 401 problem and challenge apart from its trace ID, with the proposed code `INVALID_CREDENTIALS`
- **AND** the Gateway makes one attempt and logs no unverified user identity, password or token

#### Scenario: Reject a malformed request
- **WHEN** the JSON body is invalid or violates the login schema in `review/login.openapi.yaml`
- **THEN** the Gateway returns HTTP 400 without issuing a token

#### Scenario: Reserve the anonymous operation
- **WHEN** a service document or route declares `auth.login` or anonymous access for another operation
- **THEN** it cannot expose an anonymous route or tool

#### Scenario: No local login in Entra mode
- **WHEN** a client posts credentials to `/auth/login` on an instance started with `--auth-mode=entra`
- **THEN** the Gateway returns HTTP 404 and issues no token
- **AND** it neither reads local accounts nor sends the credentials to Entra

#### Scenario: Honor key withdrawal and expiry
- **WHEN** the active verification keys no longer include the local signing key or have reached their maximum age
- **THEN** valid credentials receive HTTP 503 with a traceable `SERVICE_UNAVAILABLE` problem, `Cache-Control: no-store` and no access token
- **AND** invalid credentials still receive HTTP 401 and protected calls cannot use a withdrawn key

#### Scenario: Continue signing during overlap
- **WHEN** a fresh key set includes the current signer alongside its replacement
- **THEN** a new local token can be used by the same replica without restarting it
