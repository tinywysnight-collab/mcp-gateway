{{/* Dashboard and rule queries share one deployment scope and window.
     A circuit gauge also exists on old pods. It supplies the target inventory
     for coverage only. Never infer a zero outcome rate from missing data. */}}
{{- define "mcp-gateway.toolQueries" -}}
{{- $scope := printf "namespace=%q,service=\"gateway\"" .Values.namespaces.business -}}
{{- $window := .Values.monitoring.toolAlerts.window -}}
{{- $dep := "cluster, namespace, service" -}}
{{- $pod := print $dep ", pod" -}}
{{- $target := print $dep ", target" -}}
{{- $up := printf "max by (%s) (up{%s})" $pod $scope -}}
{{- $live := printf "(%s == 1)" $up -}}
{{- $ready := printf "count by (%s) (%s)" $dep $live -}}
{{- $health := printf "min by (%s) (%s)" $dep $up -}}
{{- $zero := printf "0 * max by (%s) (gateway_upstream_circuit_state{%s} and on (%s) %s)" $target $scope $pod $live -}}
{{- $gateway := "overloaded|circuit_open|upstream_timeout|upstream_failure|gateway_error" -}}
{{- $eligible := print "success|tool_error|" $gateway -}}
{{- $all := print $eligible "|invalid_params|canceled" -}}
{{- $metric := printf "gateway_mcp_tool_calls_total{%s,result=~%q}" $scope $all -}}
{{- $queries := dict "ready" $ready "failedScrapes" (printf "sum by (%s) (1 - %s)" $dep $up) -}}
{{- $sampled := printf "(count_over_time(%s[%s]) >= 2) and %s" $metric $window $metric -}}
{{- range $key, $series := dict "covered" $metric "sampled" $sampled -}}
  {{- $distinct := printf "count by (%s, target, result) (%s and on (%s) %s)" $pod $series $pod $live -}}
  {{- $count := printf "count by (%s) (count by (%s, target) (%s) == 9)" $target $pod $distinct -}}
  {{- $_ := set $queries $key (printf "(%s or %s)" $count $zero) -}}
{{- end -}}
{{- $coverage := printf "(%s / on (%s) group_left %s)" $queries.covered $dep $ready -}}
{{- $_ := set $queries "coverage" $coverage -}}
{{- $complete := printf "(%s == on (%s) group_left %s) and on (%s) (%s == 1)" $queries.sampled $dep $ready $dep $health -}}
{{- $filters := dict "eligible" $eligible "success" "success" "business" "tool_error" "failure" $gateway "overload" "overloaded" "unsuccessful" (print "tool_error|" $gateway) "invalid" "invalid_params" "canceled" "canceled" -}}
{{- range $key,$filter := $filters -}}
  {{- $counter := printf "gateway_mcp_tool_calls_total{%s,result=~%q}" $scope $filter -}}
  {{- $rate := printf "sum by (%s) (rate(%s[%s]) and %s and on (%s) %s)" $target $counter $window $counter $pod $live -}}
  {{- $_ := set $queries $key $rate -}}
{{- end -}}
{{- range $key := list "success" "business" "failure" "overload" "unsuccessful" -}}
  {{- $_ := set $queries (print $key "Ratio") (printf "((%s / (%s > 0)) and (%s))" (get $queries $key) $queries.eligible $complete) -}}
{{- end -}}
{{- $_ := set $queries "global" (printf "sum by (%s) (rate(gateway_requests_shed_total{%s,scope=\"global\",target=\"none\"}[%s]))" $dep $scope $window) -}}
{{- toJson $queries -}}
{{- end -}}

{{- define "mcp-gateway.seconds" -}}
{{- if not (regexMatch "^[1-9][0-9]{0,6}[smh]$" (toString .)) -}}
{{- fail "Use a positive whole duration in s, m or h for tool alert windows, hold and scrape interval" -}}
{{- end -}}
{{- mul (int (regexFind "^[0-9]+" (toString .))) (get (dict "s" 1 "m" 60 "h" 3600) (regexFind "[smh]$" (toString .))) -}}
{{- end -}}

{{/* Keep the panel expressions identical to the opt-in alert queries.
     The static Minikube copy is checked by deploy/helm/check-tool-alerts.py. */}}
{{- define "mcp-gateway.toolPanels" -}}
{{- $q := include "mcp-gateway.toolQueries" . | fromJson -}}
{{- $panels := list
  (dict "name" "MCP tool outcomes" "unit" "percentunit"
    "series" (list "successRatio" "unsuccessfulRatio" "businessRatio" "failureRatio" "overloadRatio")
    "legends" (list "success" "all failures" "tool errors" "Gateway failures" "overload")
    "help" "Overload is part of Gateway failures. Ratios require positive eligible traffic, full coverage, healthy scrapes and two samples per series.")
  (dict "name" "MCP traffic and exclusions per second" "unit" "ops"
    "series" (list "success" "eligible" "invalid" "canceled")
    "legends" (list "successful" "eligible" "invalid parameters" "canceled")
    "help" "Observed rates may be partial. Invalid parameters and cancellations are excluded from eligible traffic.")
  (dict "name" "MCP coverage and warm-up (pods)" "unit" "short"
    "series" (list "covered" "sampled" "ready")
    "legends" (list "all nine results" "at least two samples" "successful scrapes")
    "help" "Compare covered and warmed pods with successful scrapes. A smaller first count means partial coverage. A smaller second count indicates warm-up.")
  (dict "name" "MCP exporter coverage" "unit" "percentunit"
    "series" (list "coverage") "legends" (list "covered / scraped")
    "help" "Below 100% means incomplete coverage. No successful scrapes means coverage is unknown. Check scrape health before declaring recovery.")
  (dict "name" "Global HTTP admission refusals per second" "unit" "ops"
    "series" (list "global") "legends" (list "global")
    "help" "Refused before target selection. Compare with HTTP 503 responses.")
  (dict "name" "Failed Gateway scrapes" "unit" "short"
    "series" (list "failedScrapes") "legends" (list "failed scrapes")
    "help" "Any failed scrape hides tool ratios. No series means no discovered endpoints. Check discovery separately.")
-}}
{{- range $i, $panel := $panels -}}
  {{- $targets := list -}}
  {{- range $j, $key := $panel.series -}}
    {{- $legend := printf "{{cluster}} {{target}} %s" (index $panel.legends $j) -}}
    {{- $targets = append $targets (dict "expr" (get $q $key) "legendFormat" $legend "refId" (printf "%c" (add 65 $j))) -}}
  {{- end -}}
  {{- $pos := dict "h" 8 "w" 12 "x" (mul 12 (mod $i 2)) "y" (add 21 (mul 8 (div $i 2))) -}}
  {{- $fields := dict "defaults" (dict "unit" $panel.unit) "overrides" (list) -}}
  {{- $ds := dict "type" "prometheus" "uid" "prometheus" -}}
  {{- if $i }},{{ end }}
  {{ dict "id" (add 20 $i) "datasource" $ds "fieldConfig" $fields "gridPos" $pos "title" $panel.name "description" $panel.help "type" "timeseries" "targets" $targets | toJson }}
{{- end -}}
{{- end -}}
