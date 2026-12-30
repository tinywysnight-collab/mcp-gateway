# Proposal

## Why

A reused connection closed during a local rollout produced a Gateway 502 with an empty access reason. Some business failures also lacked a reason, so a trace alone could not distinguish a lost connection from an upstream response.

## What Changes

- Complete failed and denied access records for REST and MCP at the Gateway and the Go service middleware. Preserve specific authorization, retry and tool outcomes.
- Classify transport failures from typed errors and report connection reuse when observed. Keep diagnostic values bounded and exclude errors, secrets, raw URLs and payloads.
- Give failure events safe cause categories and document how to correlate evidence during a rollout.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `request-observability` defines safe failure attribution on access and event records.

## Impact

Changes affect Gateway logging, Go middleware, tests and the monitoring guide. There are no new dependencies, APIs, deployment settings, metrics labels or retries. Pod inventory, rollout policy and the log collection system remain separate.
