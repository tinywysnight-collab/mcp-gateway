# local-authentication Specification

## Purpose

Let a local-mode instance authenticate people without a network connection to Microsoft Entra ID. Use the local token for HTTP APIs (REST) and Model Context Protocol (MCP) tools.

## Requirements

### Requirement: Local sign-in
In local mode the Gateway SHALL accept an anonymous HTTPS POST only at `/auth/login`. It SHALL check the username and password against an enabled local account and its salted password hash, with no call or fallback to another identity provider.

#### Scenario: E01 Sign in without Entra
- **WHEN** the Gateway starts with `--auth-mode=local` without Entra settings and an enabled user supplies valid credentials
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

### Requirement: Local client token checks
In local mode the Gateway SHALL authenticate every protected REST and MCP request with a client bearer token. It SHALL verify the allowed algorithm, signature, issuer, audience and expiration and require issue time, tenant and stable subject. It SHALL select a trusted client key by `kid` and ignore caller-supplied key URLs.

#### Scenario: E03 Reject tokens outside their profile
- **WHEN** a request has no bearer token, an expired token, a token for another audience, an Entra token, an internal token or a token without a trusted signature
- **THEN** the Gateway returns HTTP 401 with a Bearer challenge and makes no business call
- **AND** the client must sign in again after expiry

### Requirement: Current account and roles
In local mode the Gateway SHALL resolve tenant `local` and the verified subject (`sub`) against current accounts and permissions on each request. A username is for display only. Token claims and caller headers SHALL NOT grant roles.

#### Scenario: Recheck a live session
- **WHEN** an account is removed or disabled and the same client reuses its token on an open connection after the Gateway reloads
- **THEN** the next protected request is rejected before forwarding

#### Scenario: Change a password
- **WHEN** a valid account changes its password without changing roles or enabled status
- **THEN** new logins require the new password and previously issued tokens remain valid until expiry subject to current access checks
