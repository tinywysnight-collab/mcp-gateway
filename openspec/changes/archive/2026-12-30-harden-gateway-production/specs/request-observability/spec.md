# Spec Delta

## ADDED Requirements

### Requirement: Record the client network address
Each Gateway access record SHALL include `client_ip`. With a configured trusted proxy hop count of N greater than zero, it SHALL be the Nth address from the right of the `X-Forwarded-For` values; otherwise it SHALL be the TCP peer address. Missing or malformed headers SHALL fall back to the peer address. The Gateway SHALL NOT forward the header upstream or use the address for authorization. The address SHALL appear only in access records, never in metric labels or spans.

#### Scenario: Record the address behind a trusted reverse proxy
- **WHEN** the trusted proxy hop count is 1 and the upstream reverse proxy forwards a request with `X-Forwarded-For: 198.51.100.7, 203.0.113.9`
- **THEN** the access record has `client_ip` equal to `203.0.113.9`

#### Scenario: Ignore a spoofed header without a trusted proxy
- **WHEN** the trusted proxy hop count is 0 and a client sends `X-Forwarded-For: 10.0.0.1`
- **THEN** the access record uses the TCP peer address, and no metric or span contains either address
