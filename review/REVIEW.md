# Phase 1 design review

Review SPEC.md first. Treat review/gateway-targets.yaml, review/permissions.yaml, review/users.example.yaml and review/login.openapi.yaml as the local demo inputs. For Entra, review `entraGroupRoles` and `entraClientRoles` in `SPEC.md`. Use [the local demo](../docs/Local-Demo.html) to start the five programs. Compare the acceptance table with [the verification record](../docs/Verification.html).

## Review questions

1. Can a user list or directly call a tool outside the selected group? Does a shared tool keep the correct target and audience?
2. Does each instance accept only the selected login mode? Check cross-mode rejection, separate internal tokens, owner identity, local account disablement and the intersection of verified group and direct Agent permissions. Confirm that receivers separately enforce their own caller actions and roles.
3. Do credentials or sensitive values reach other pods, discovery results, logs or responses?
4. What is the impact of a stale pod during revocation or rotation? Can a connection keep old permissions after its service reloads?
5. Are retries bounded to the selected operation? Does a GET allow at most three additional attempts? Is duplication possible across tiers?
6. Does each ready pod have one scrape target? Can only the monitoring identity read metrics? Do retries and sensitive labels affect the results?
7. Can a reviewer verify each requirement in E01–E20? Identify missing normal cases and gaps between the examples and the text.

For each finding, give the severity, exact section or file, a short example of the impact, and the smallest fix. Separate confirmed problems from assumptions. Keep rate limiting in Phase 2 and a shared SDK on the roadmap. Do not report the absence of those future features as Phase 1 defects.

## Verification scope

The reference test uses the legacy routes fixture, sample users and permissions with the actual route and role filters. It checks the configured tool-group lists and direct call decisions. It does not establish that any network endpoint has been deployed. The password hashes are deliberately placeholders. The reference test does not verify local login, Entra sign-in or group mapping. The separate `TestFiveProcesses` suite in `e2e` uses the service digests in `gateway-targets.yaml`. It exercises E19 and E20, both login modes and group mapping across all five processes with a local issuer. Record live test tenant sign-in separately. AD lookup for missing groups is follow-up work.

For E17, compare actual Prometheus scrapes of the Gateway with the operation counts in [the monitoring guide](../docs/Observability.html). For E18, compare discovered Gateway targets with ready replicas before and after scaling. A local collector test alone cannot verify either discovery or scrape authorization.

Run `go test -race -count=1 ./review` in the complete Go source package. The standalone review set contains the design documents and configuration only.
