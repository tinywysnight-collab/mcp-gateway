{{/* One independent scope per enabled reader. "health" is an explicit exemption
     from release comparison. An absent target never changes the scope. */}}
{{- define "mcp-gateway.reloadScopes" -}}
{{- $r := .Values.monitoring.reload -}}
{{- $periods := $r.checkPeriods -}}
{{- $gateway := dict "policy" "policy" "routes" "routes" -}}
{{- if eq .Values.authMode "local" -}}
  {{- $_ := set $gateway "users" "users" -}}
  {{- $_ := set $gateway "jwtkeys" "local-jwtkeys" -}}
{{- else -}}
  {{- $_ := set $gateway "entra_keys" "health" -}}
  {{- if .Values.entra.oauth.enabled }}{{ $_ := set $gateway "entra_oauth" "health" }}{{ end -}}
{{- end -}}
{{- $apps := dict "gateway" (dict "readers" $gateway "checkPeriod" $periods.gateway) -}}
{{- range $name, $svc := dict "mcp-notes" .Values.workloads.mcpNotes "mcp-projects" .Values.workloads.mcpProjects "rest-profile" .Values.workloads.restProfile "rest-reports" .Values.workloads.restReports -}}
  {{- if $svc.enabled -}}
    {{- $_ := set $apps $name (dict "readers" (dict "policy" "policy" "jwtkeys" "internal-jwtkeys") "checkPeriod" $periods.receiver) -}}
  {{- end -}}
{{- end -}}
{{- if .Values.workloads.a2ui.enabled -}}
  {{- $_ := set $apps "a2ui" (dict "readers" (dict "policy" "policy") "checkPeriod" $periods.receiver) -}}
{{- end -}}
{{- $tlsDefault := ternary "health" "managed" (ne (include "mcp-gateway.useCertManager" .) "") -}}
{{- range $name, $app := $apps -}}
  {{- $mode := get $r.tlsModes $name | default $tlsDefault -}}
  {{- if not (has $mode (list "managed" "health")) }}{{ fail "reload.tlsModes must be managed or health" }}{{ end -}}
  {{- $_ := set $app.readers "tls" (ternary "health" (printf "%s-tls" $name) (eq $mode "health")) -}}
{{- end -}}
{{- range $name, $app := $r.externalWorkloads -}}
  {{- if or (hasKey $apps $name) (not $app.readers) }}{{ fail "reload.externalWorkloads must be distinct and list readers" }}{{ end -}}
  {{- $_ := set $apps $name $app -}}
{{- end -}}
{{- $rows := list -}}
{{- $valid := "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" -}}
{{- range $name, $app := $apps -}}
  {{- $container := $app.container | default $name -}}
  {{- if not (and (regexMatch $valid $name) (regexMatch $valid $container)) }}{{ fail "invalid reload workload or container" }}{{ end -}}
  {{- range $component, $scope := $app.readers -}}
    {{- if not (and (has $component (list "policy" "routes" "users" "tls" "jwtkeys" "entra_keys" "entra_oauth")) (regexMatch $valid $scope)) }}{{ fail "invalid reload reader or scope" }}{{ end -}}
    {{- if and (eq $component "policy") (ne $scope "policy") }}{{ fail "all policy readers share the policy target" }}{{ end -}}
    {{- $period := $app.checkPeriod | default $periods.receiver -}}
    {{- if eq $component "entra_keys" }}{{ $period = $periods.remote }}{{ end -}}
    {{- $managed := ne $scope "health" -}}
    {{- $marker := ternary (printf "mcp-%s-%s" $.Values.namespaces.business $scope) "none" $managed -}}
    {{- $rows = append $rows (dict "workload" $name "app_container" $container "component" $component "mode" (ternary "managed" "health" $managed) "marker" $marker "period" (include "mcp-gateway.positiveDurationSeconds" $period | int)) -}}
  {{- end -}}
{{- end -}}
{{- toJson $rows -}}
{{- end -}}
