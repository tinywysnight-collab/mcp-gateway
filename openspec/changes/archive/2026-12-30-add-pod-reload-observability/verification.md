# Verification

## Local checks

- The independent catalog suite passed with `go test -count=1 ./internal/catalog -run 'TestPermissionMetadata|TestReject|TestCatalogReadCannotRunTool|TestResourcePermissionMetadata'`.
- All four starter metadata tests passed. Both the one-file REST and two-file MCP variants compiled. Neither the starters nor the portable middleware import Gateway internals.
- `go test -race -count=1 ./internal/...`, `go test -race -count=1 ./pkg/gwauth`, `go test -race -count=1 ./e2e`, `go test -race ./...` and `go vet ./...` passed. The multi-process suite checked access decisions, trace correlation, sensitive-data exclusion, grant withdrawal, configuration changes and continued operation without Prometheus. Business route registrations, retry metadata and business grants were unchanged. The example adds only monitoring permissions. Unsafe release identifiers are masked in audit output.
- Helm and Kustomize profile checks passed, including the EKS monitoring-off case. The publisher, event-history and Prometheus rule fixtures passed. The existing tool dashboard queries and alert tests passed. The tests used promtool 3.17.0.
- A headless Chrome check followed links from the documentation index to the operator, onboarding and verification guides. It exercised both language buttons and checked the new section links.

## Isolated rollout

The test used an isolated Minikube profile, two Gateway pods and two REST profile pods. Each ran a binary built from this change. Prometheus 3.17.0 scraped the private listeners over mutual TLS. The test used five-second scrapes and rule evaluations. Seven independent target declarations matched all 16 readers at baseline. To control delivery to individual replicas, the test initially staged the policy on an in-memory volume seeded from a synthetic Secret. The deployment templates retain read-only directory mounts.

At each step the test evaluated the four stat queries and the table at the same instant, checked pod names and UIDs against Kubernetes and selected each workload individually. Times below are observations from the start of the indicated action to the first matching query. They do not predict production latency.

| Action | Applied | Pending | Rejected | Unknown | Observed after |
| --- | ---: | ---: | ---: | ---: | ---: |
| Verified startup on v11 | 4 | 0 | 0 | 0 | Baseline |
| Declared v12 before delivery | 0 | 4 | 0 | 0 | 6.1 s |
| Delivered v12 to one pod of each workload | 2 | 2 | 0 | 0 | 8.3 s |
| Supplied invalid YAML to the second receiver | 2 | 1 | 1 | 0 | 6.5 s |
| Repaired the document and finished v12 | 4 | 0 | 0 | 0 | 9.8 s |
| Withdrew scrape permission from one receiver after declaring v13 | 0 | 3 | 0 | 1 | 8.8 s |
| Restored scrape access with v14 | 4 | 0 | 0 | 0 | 9.3 s |
| Replaced one Gateway pod | 4 | 0 | 0 | 0 | 14.7 s |

The rejected row retained v11 and triggered the rejection alert. The remaining pending Gateway triggered the normal mismatch alert 300 seconds after the first mismatch. The lost scrape showed `scrape_failed` and no active revision. The replacement acquired a new UID and reported `startup`. The three surviving pods reported `reload`.

Grafana 13.4.1 rendered the independent view in Chrome. The policy filter showed the four individual pods, the expected totals and the status of the shared release. All 38 queries from the full dashboard ran successfully. The existing request and latency queries returned data after synthetic requests. All 63 rules evaluated successfully, including the three existing tool alerts and six configuration alerts.

## Urgent withdrawal and safe recovery

All four replicas initially allowed the synthetic profile request. After declaration of urgent v16, the revocation alert fired for all four unresolved readers within 6.1 seconds of publication. Delivering the change to three replicas left exactly one pending receiver and one alert for its pod UID. The last delivery removed the alert and confirmed all four readers within 7.5 seconds.

Direct requests using valid synthetic credentials returned HTTP 403 on both Gateway pods and both receivers. Login and catalog reads still returned HTTP 200. Each service logged its own denial at the correct policy version. A safe v17 release retained the withdrawal. All four readers matched again within 8.4 seconds of delivery. The same positive controls and four denials passed again. The release helper cleared urgency only after confirmation and direct denial checks.

## Read-only Secret delivery

The final test restored the chart's unmodified Deployment manifests and waited for the four new replicas to start on v17. After declaring v18 the publisher changed only the shared permissions Secret. The dashboard observed one match after 33.8 seconds, three after 48.5 seconds and four after 63.4 seconds. Each process reported exactly one policy reload. All pod UIDs and restart counters stayed unchanged. All four direct denial checks passed again and all seven release targets were complete.

These results cover a synthetic cluster and Prometheus rule evaluation. They do not establish production readiness, network policy enforcement by a production network plugin, or notification delivery. No production system or external notification receiver was used.
