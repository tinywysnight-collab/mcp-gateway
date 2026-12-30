# Spec Delta

## ADDED Requirements

### Requirement: Verify receiver DNS SANs on mTLS reload and enforce strict service config bounds
When expected DNS names are configured for a receiving service's mTLS listener, initial loading and hot-reload SHALL verify that the server leaf certificate contains every expected DNS Subject Alternative Name before activating the replacement. Starter demo configurations SHALL reject unknown YAML fields and missing required listener, policy, TLS, or verification settings at startup, and Entra Gateway configurations SHALL require `maxKeyAge` to be at least fifteen minutes.

#### Scenario: Reject a hot-reloaded certificate issued for a different service under the same CA
- **WHEN** a receiving service configured with expected DNS names receives a valid certificate-and-key pair signed by the trusted CA for a different service's DNS SAN
- **THEN** the reload is rejected with a structured `reload_rejected` event and existing handshakes keep using the previous valid server certificate

#### Scenario: Reject incomplete demo settings or sub-interval Entra key age at startup
- **WHEN** a starter demo starts with an unknown YAML field or an empty `listen` or `permissions` path, or the Gateway starts in Entra mode with `maxKeyAge` shorter than 15 minutes
- **THEN** startup fails immediately with a structured configuration error before serving traffic
