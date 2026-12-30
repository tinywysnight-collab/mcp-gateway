# Design

## Context

One access record already carries the trace, operation, target, outcome, HTTP status, MCP error and actual retry count. Specific MCP reasons also drive existing operational queries. The standalone service middleware cannot import Gateway internals.

## Goals / Non-Goals

Provide safe failure categories at the layer that observed them. Preserve successful requests, wire responses, retry policy and metric labels. External log shipping, pod identity enrichment and deployment strategy remain operator concerns.

## Decisions

- Populate reasons at the decision point and use a bounded fallback at finalization. Record the ordered causes of actual retries in the same entry. A canceled wait does not add a reason or increase the count.
- Observe the last attempted connection with HTTP tracing. Report a disconnect cause only from typed transport evidence. Never classify a connection as a deployment failure from timing alone.
- Keep service classification local to the two-file middleware and extend the existing event emitters. Reuse existing event names and request fields so dashboards continue to work.

## Risks / Trade-offs

- An upstream error can arrive after HTTP 200 headers. Check the outcome as well as the status.
- Connection evidence and trace IDs do not prove that a write succeeded. Inspect the destination's business state before retrying it.
- Clients may see mixed log shapes during rollout. Queries must tolerate absent optional fields.
