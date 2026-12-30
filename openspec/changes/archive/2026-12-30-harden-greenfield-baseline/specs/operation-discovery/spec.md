# Spec Delta

## ADDED Requirements

### Requirement: Retain stale catalogs on MCP pagination 503s and expire them promptly on read
Runtime discovery SHALL classify HTTP 502, 503, and 504 responses during MCP `tools/list` and `resources/list` pagination as transient failures eligible for startup retry and stale-catalog retention, while still evicting immediately on HTTP 401 or 403. Catalog entries retained after a transient refresh failure SHALL expire no later than `catalogMaxStale` from their last successful refresh even before the next discovery pass finishes, without expiring healthy services between scheduled refreshes.

#### Scenario: Retain and promptly expire a catalog after an MCP pagination 503
- **WHEN** an already discovered MCP service returns HTTP 503 on page two of `tools/list` within `catalogMaxStale` and time then advances past `catalogMaxStale` before the next discovery tick runs
- **THEN** the Gateway retains the service's previous catalog immediately after the 503 refresh and stops serving its operations and cached MCP views as soon as `catalogMaxStale` elapses on read
- **AND** a healthy service whose `discoveryInterval` exceeds `catalogMaxStale` remains available between normal refreshes
