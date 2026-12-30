# Tasks

## 1. Complete access diagnostics

- [x] 1.1 Classify Gateway REST forwarding failures and confirm a reused connection closure, retry counts, status, trace correlation and safe output.
- [x] 1.2 Preserve MCP reason contracts while recording transport and resource failures. Cover interrupted responses and cancellation.
- [x] 1.3 Complete receiver REST and MCP failure reasons. Verify that Gateway and receiver finalizers retain specific categories and never log private text.

## 2. Explain lifecycle failures

- [x] 2.1 Classify startup, discovery, refresh and drain failures using the existing structured events. Verify safe fields and prior configuration retention.

## 3. Verify and document

- [x] 3.1 Document diagnostic fields, trace queries and rollout limitations in both languages.
- [x] 3.2 Validate the change and run race, integration and log safety tests.
