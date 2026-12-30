{{- define "mcp-gateway.reloadAlerts" -}}
{{- $a := .r.alerts -}}
{{- if $a.enabled -}}
{{- $_ := include "mcp-gateway.positiveDurationSeconds" $a.pendingFor -}}
{{- $_ := include "mcp-gateway.positiveDurationSeconds" $a.missingFor -}}
{{- if not (regexMatch "^https://[A-Za-z0-9.-]+(:[0-9]+)?/[^[:space:]]+$" $a.runbookURL) }}{{ fail "reload.alerts.runbookURL requires an HTTPS runbook link" }}{{ end -}}
{{- $s := .scope -}}
{{- $w := "cluster,namespace,workload" -}}
{{- $k := "cluster,namespace,workload,pod,pod_uid,component" -}}
{{- $critical := dict "severity" "critical" -}}
{{- $warning := dict "severity" "warning" -}}
- alert: MCPConfigReloadRejected
  expr: |
    group by ({{ $k }}) (
      mcp_reload:rejected{ {{ $s }} }
      or (mcp_reload:expected{ {{ $s }} } and on({{ $k }})
        (increase(config_reload_total{ {{ $s }},result="rejected" }[{{ mul 3 .interval }}s]) > 0))
    )
  labels: {{ $critical | toJson }}
  annotations:
    summary: 'A reader rejected an update on {{`{{ $labels.namespace }}/{{ $labels.pod }} ({{ $labels.component }})`}}'
    runbook_url: {{ $a.runbookURL | quote }}
- alert: MCPConfigRevisionPending
  expr: |
    group by ({{ $k }},marker,desired_revision) (mcp_reload:pending{ {{ $s }},urgency="normal" })
  for: {{ $a.pendingFor }}
  labels: {{ $critical | toJson }}
  annotations:
    summary: 'A reader is still waiting for {{`{{ $labels.desired_revision }} on {{ $labels.namespace }}/{{ $labels.pod }}`}}'
    runbook_url: {{ $a.runbookURL | quote }}
- alert: MCPConfigRevocationUnconfirmed
  expr: |
    (group by ({{ $k }},marker) (mcp_reload:state{ {{ $s }},component="policy",state!="applied" })
     or group by ({{ $w }},component,marker) (
       mcp_reload:scope{ {{ $s }},component="policy" } and on({{ $w }}) mcp_reload:inventory_problem{ {{ $s }} }
     ))
    * on(marker) group_left(desired_revision) mcp_reload:target{ {{ $s }},urgency="urgent" }
  labels: {{ $critical | toJson }}
  annotations:
    summary: 'Verify the urgent policy withdrawal on {{`{{ $labels.namespace }}/{{ $labels.workload }}`}}'
    runbook_url: {{ $a.runbookURL | quote }}
- alert: MCPConfigPolicyTargetMissing
  expr: |
    group by ({{ $w }},component,marker) (mcp_reload:scope{ {{ $s }},component="policy" }
      unless on(marker) mcp_reload:target{ {{ $s }} })
  labels: {severity: critical, reason: target_missing}
  annotations:
    summary: 'The expected policy is unverified for {{`{{ $labels.namespace }}/{{ $labels.workload }}`}}'
    runbook_url: {{ $a.runbookURL | quote }}
- alert: MCPConfigChecksStalled
  expr: |
    group by ({{ $k }},reason) (mcp_reload:unobserved{ {{ $s }},reason="check_stalled" })
  labels: {{ $warning | toJson }}
  annotations:
    summary: 'Checks are overdue on {{`{{ $labels.namespace }}/{{ $labels.pod }} ({{ $labels.component }})`}}'
    runbook_url: {{ $a.runbookURL | quote }}
- alert: MCPConfigEvidenceMissing
  expr: |
    group by ({{ $k }},reason) (
      mcp_reload:unobserved{ {{ $s }},reason!="check_stalled" }
      or mcp_reload:unknown{ {{ $s }},reason="revision_unavailable" }
      or label_replace((mcp_reload:scope{ {{ $s }},mode="managed",component!="policy" }
          unless on(marker) mcp_reload:target{ {{ $s }} }), "reason","target_missing","","")
      or (mcp_reload:scope{ {{ $s }} }
          * on({{ $w }}) group_left(reason) mcp_reload:inventory_problem{ {{ $s }} })
    )
  for: {{ $a.missingFor }}
  labels: {{ $warning | toJson }}
  annotations:
    summary: 'Incomplete reload evidence for {{`{{ $labels.namespace }}/{{ $labels.workload }} ({{ $labels.reason }})`}}'
    runbook_url: {{ $a.runbookURL | quote }}
{{- end -}}
{{- end -}}
