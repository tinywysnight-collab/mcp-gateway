{{- define "mcp-gateway.reloadFilters" -}}
{{- $scope := printf "cluster=%q,namespace=%q" .Values.monitoring.cluster .Values.namespaces.business -}}
{{- $filters := list -}}
{{- range $label := list "workload" "component" -}}
  {{- $expr := printf "query_result(group by (%s) (mcp_reload:scope{%s} or config_active_info{%s}))" $label $scope $scope -}}
  {{- $filters = append $filters (dict "type" "query" "name" $label "label" (title $label)
    "datasource" (dict "type" "prometheus" "uid" "prometheus") "query" $expr "definition" $expr
    "regex" (printf "/%s=\"([^\"]+)\"/" $label) "refresh" 2 "multi" true "includeAll" true "allValue" ".*"
    "current" (dict "text" "All" "value" "$__all") "options" (list)) -}}
{{- end -}}
{{- $filters | toJson -}}
{{- end -}}

{{- define "mcp-gateway.reloadPanels" -}}
{{- $ds := dict "type" "prometheus" "uid" "prometheus" -}}
{{- $work := printf "cluster=%q,namespace=%q,workload=~\"$workload\"" .Values.monitoring.cluster .Values.namespaces.business -}}
{{- $s := printf "%s,component=~\"$component\"" $work -}}
{{- $site := printf "cluster=%q,namespace=%q" .Values.monitoring.cluster .Values.namespaces.business -}}
{{- $managed := printf "mcp_reload:scope{%s,mode=\"managed\"}" $s -}}
{{- $complete := printf "(mcp_reload:complete{%s} and on(marker) %s)" $site $managed -}}
{{- $gaps := printf "mcp_reload:inventory_problem{%s} or label_replace((%s unless on(marker) mcp_reload:target{%s}),\"reason\",\"target_missing\",\"\",\"\")" $work $managed $site -}}
{{- $coverage := printf "%s or label_replace((%s == 1),\"reason\",\"complete\",\"\",\"\") or label_replace((%s == 0),\"reason\",\"unconfirmed\",\"\",\"\")" $gaps $complete $complete -}}
{{- $k := "workload,pod,pod_uid,component" -}}
{{- $up := printf "up{%s,pod_uid!=\"\"}" $work -}}
{{- $active := printf "config_active_info{%s}" $s -}}
{{- $raw := printf "((%s and ignoring(component,origin,revision) (%s == 1)) unless on(workload,component) mcp_reload:scope{%s})" $active $up $s -}}
{{- $row := printf "mcp_reload:row{%s} or on(%s) label_replace(group by (%s,revision,origin) (%s),\"state\",\"observed\",\"\",\"\")" $s $k $k $raw -}}
{{- $join := "label_join(%s,\"reader\",\" / \",\"workload\",\"pod\",\"pod_uid\",\"component\")" -}}
{{- $count := printf "config_reload_total{%s}" $s -}}
{{- $history := printf "(increase(%s[$__range]) and %s offset $__range and (%s >= 0) and (count_over_time(%s[$__range]) >= 2) and (count_over_time(%s[$__range]) == ignoring(component,result) group_left count_over_time(%s[$__range])) and ignoring(component,result) (min_over_time(%s[$__range]) == 1))" $count $count $count $count $count $up $up -}}
{{- $history = printf "max by (%s,result) (%s)" $k $history -}}
{{- $queries := list (dict "refId" "A" "format" "table" "instant" true "range" false "expr" (printf $join $row)) -}}
{{- range $entry := list
    (list "B" "applied" "config_last_applied_timestamp_seconds" 1000)
    (list "C" "checked" "config_last_check_timestamp_seconds" 1000)
    (list "D" "success" "config_last_reload_success" 1) -}}
  {{- $live := printf "(mcp_reload:value{%s,field=%q} and on(%s) mcp_reload:available{%s})" $s (index $entry 1) $k $s -}}
  {{- $basic := printf "(%s{%s} and on(%s) %s)" (index $entry 2) $s $k $raw -}}
  {{- $expr := printf "max by (reader) (%s) * %d" (printf $join (printf "%s or %s" $live $basic)) (index $entry 3) -}}
  {{- $queries = append $queries (dict "refId" (index $entry 0) "format" "table" "instant" true "range" false "expr" $expr) -}}
{{- end -}}
{{- range $ref,$result := dict "E" "success" "F" "rejected" -}}
  {{- $series := replace "config_reload_total{" (printf "config_reload_total{result=%q," $result) $history -}}
  {{- $expr := printf "max by (reader) (%s)" (printf $join (printf "%s and on(%s) (%s)" $series $k $row)) -}}
  {{- $queries = append $queries (dict "refId" $ref "format" "table" "instant" true "range" false "expr" $expr) -}}
{{- end -}}
{"id":40,"type":"row","title":"Configuration & Hot Reload","collapsed":false,"panels":[],"gridPos":{"x":0,"y":45,"w":24,"h":1}},
{{ range $i, $state := list "applied" "pending" "rejected" "unknown" -}}
{
  "id":{{ add 41 $i }},"type":"stat","title":"{{ title $state }} · pod readers","datasource":{{ $ds | toJson }},
  "gridPos":{"x":{{ mul $i 6 }},"y":46,"w":6,"h":4},
  "description":"Current managed readers. Check inventory and desired revisions before declaring completion.",
  "fieldConfig":{"defaults":{"color":{"mode":"fixed","fixedColor":"{{ index (list "blue" "orange" "red" "purple") $i }}"},"noValue":"Unverified"},"overrides":[]},
  "options":{"colorMode":"value","graphMode":"none","reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":false}},
  "targets":[{"refId":"A","instant":true,"range":false,"expr":{{ printf "sum(mcp_reload:state{%s,state=%q}) or (0 * sum(mcp_reload:state{%s}))" $s $state $s | toJson }}}]
},
{{ end -}}
{
  "id":45,"type":"table","title":"Current configuration by pod","datasource":{{ $ds | toJson }},
  "gridPos":{"x":0,"y":50,"w":24,"h":11},
  "description":"One row per pod and reader. Observed means direct samples only. Health-only sources have no release target. Recent counts are sampled estimates for the selected range. A dash means insufficient evidence.",
  "targets":{{ $queries | toJson }},
  "transformations":[
    {"id":"joinByField","options":{"byField":"reader","mode":"outerTabular"}},
    {"id":"organize","options":{
      "excludeByName":{"reader":true,"Time":true,"Time 1":true,"Time 2":true,"Time 3":true,"Time 4":true,"Time 5":true,"Time 6":true,"Value #A":true,"__name__":true,"namespace":true,"cluster":true,"marker":true},
      "indexByName":{"workload":0,"pod":1,"component":2,"state":3,"reason":4,"desired_revision":5,"revision":6,"origin":7,"Value #B":8,"Value #C":9,"Value #D":10,"Value #E":11,"Value #F":12,"urgency":13,"mode":14,"pod_uid":15},
      "renameByName":{"workload":"Workload","pod":"Pod","component":"Reader","state":"State","reason":"Reason","desired_revision":"Desired","revision":"Active","origin":"Origin","Value #B":"Last applied","Value #C":"Last check","Value #D":"Check","Value #E":"Reloads","Value #F":"Rejections","urgency":"Urgency","mode":"Mode","pod_uid":"Pod UID"}
    }}
  ],
  "fieldConfig":{"defaults":{"noValue":"—","custom":{"align":"auto","filterable":true,"minWidth":70}},"overrides":[
    {"matcher":{"id":"byName","options":"Pod"},"properties":[{"id":"custom.width","value":258}]},
    {"matcher":{"id":"byName","options":"Pod UID"},"properties":[{"id":"custom.width","value":325}]},
    {"matcher":{"id":"byName","options":"Workload"},"properties":[{"id":"custom.width","value":119}]},
    {"matcher":{"id":"byRegexp","options":"/^(Reader|Rejections)$/"},"properties":[{"id":"custom.width","value":109}]},
    {"matcher":{"id":"byRegexp","options":"/^(Desired|Active|Origin|State|Check|Reloads|Urgency|Mode)$/"},"properties":[{"id":"custom.width","value":97}]},
    {"matcher":{"id":"byRegexp","options":"/^Last (applied|check)$/"},"properties":[{"id":"unit","value":"dateTimeAsIso"},{"id":"custom.width","value":195}]},
    {"matcher":{"id":"byName","options":"State"},"properties":[{"id":"custom.cellOptions","value":{"type":"color-text"}},{"id":"mappings","value":[{"type":"value","options":{"applied":{"text":"Applied","color":"green"},"healthy":{"text":"Healthy","color":"green"},"pending":{"text":"Pending","color":"orange"},"rejected":{"text":"Rejected","color":"red"},"unknown":{"text":"Unknown","color":"purple"},"observed":{"text":"Observed","color":"blue"}}}]}]},
    {"matcher":{"id":"byName","options":"Check"},"properties":[{"id":"mappings","value":[{"type":"value","options":{"0":{"text":"Failed","color":"red"},"1":{"text":"OK","color":"green"}}}]}]},
    {"matcher":{"id":"byRegexp","options":"/^(Reloads|Rejections)$/"},"properties":[{"id":"decimals","value":1}]}
  ]},"options":{"showHeader":true,"cellHeight":"sm","frozenColumns":2}
},
{
  "id":46,"type":"table","title":"Coverage gaps and release targets","datasource":{{ $ds | toJson }},
  "gridPos":{"x":0,"y":61,"w":12,"h":8},
  "description":"Completion covers all readers of the same release, even when the workload filter hides some of them. Gaps block confirmation. A replica deficit is the number missing.",
  "targets":[{"refId":"A","format":"table","instant":true,"range":false,"expr":{{ $coverage | toJson }}}],
  "transformations":[{"id":"organize","options":{
    "excludeByName":{"Time":true,"__name__":true,"cluster":true,"namespace":true,"app_container":true,"mode":true},
    "indexByName":{"reason":0,"marker":1,"desired_revision":2,"workload":3,"component":4,"urgency":5,"Value":6},
    "renameByName":{"reason":"Status","marker":"Release","desired_revision":"Desired","workload":"Workload","component":"Reader","urgency":"Urgency"}
  }}],
  "fieldConfig":{"defaults":{"noValue":"—"},"overrides":[
    {"matcher":{"id":"byName","options":"Release"},"properties":[{"id":"custom.width","value":240}]},
    {"matcher":{"id":"byName","options":"Status"},"properties":[{"id":"custom.width","value":155},{"id":"custom.cellOptions","value":{"type":"color-text"}},{"id":"mappings","value":[{"type":"value","options":{"complete":{"text":"Complete","color":"green"},"unconfirmed":{"text":"Unconfirmed","color":"orange"}}}]}]}
  ]},"options":{"showHeader":true}
},
{
  "id":47,"type":"timeseries","title":"Sampled reloads and rejections · rolling window","datasource":{{ $ds | toJson }},
  "gridPos":{"x":12,"y":61,"w":12,"h":8},
  "description":"Each point estimates activity over the preceding Grafana rate interval. Gaps indicate incomplete history. Use activation events for exact counts and times.",
  "targets":[{"refId":"A","expr":{{ replace "$__range" "$__rate_interval" $history | toJson }},"legendFormat":"{{`{{pod}} · {{component}} · {{result}}`}}","range":true,"instant":false}],
  "fieldConfig":{"defaults":{"min":0,"custom":{"spanNulls":false}},"overrides":[]},"options":{"legend":{"displayMode":"list","placement":"bottom"}}
}
{{- end -}}
