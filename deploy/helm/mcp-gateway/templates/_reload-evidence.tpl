{{/* Match every individual sample to its own target's original scrape timestamp
     before aggregation. Identical duplicate targets collapse. Partial scrapes,
     differing values and conflicting active labels cannot establish a match. */}}
{{- define "mcp-gateway.reloadEvidence" -}}
{{- $s := .scope -}}
{{- $w := "cluster,namespace,workload" -}}
{{- $p := "cluster,namespace,workload,pod,pod_uid" -}}
{{- $k := printf "%s,component" $p -}}
{{- $up := printf "up{%s,workload!=\"\",pod_uid!=\"\"}" $s -}}
{{- $fields := list
  (list "active" "config_active_info" ",origin=~\"startup|reload\",revision=~\"[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?\"")
  (list "applied" "config_last_applied_timestamp_seconds" "")
  (list "checked" "config_last_check_timestamp_seconds" "")
  (list "success" "config_last_reload_success" "")
  (list "reloads" "config_reload_total" ",result=\"success\"")
  (list "rejections" "config_reload_total" ",result=\"rejected\"")
-}}
- record: mcp_reload:scrapes
  expr: count by ({{ $p }}) ({{ $up }})
- record: mcp_reload:scrape_time
  expr: |
    ((timestamp({{ $up }}) > time() - {{ .fresh }}) and ({{ $up }} == 1))
    > on({{ $p }}) group_left mcp_reload:started{ {{ $s }} }
- record: mcp_reload:scrape_ok
  expr: |
    group by ({{ $p }}) (
      count by ({{ $p }}) (mcp_reload:scrape_time{ {{ $s }} }) == mcp_reload:scrapes{ {{ $s }} }
    ) and on({{ $p }}) mcp_reload:ready{ {{ $s }} }
{{- range $field := $fields }}
{{- $metric := printf "%s{%s,workload!=\"\",pod_uid!=\"\"%s}" (index $field 1) $s (index $field 2) }}
- record: mcp_reload:sample
  expr: |
    {{ $metric }}
    and (timestamp({{ $metric }}) == ignoring(component,revision,origin,result) group_left mcp_reload:scrape_time{ {{ $s }} })
    and on({{ $p }}) mcp_reload:scrape_ok{ {{ $s }} }
    and on({{ $k }}) mcp_reload:expected{ {{ $s }} }
  labels: {field: {{ index $field 0 | quote }}}
{{- end }}
- record: mcp_reload:value
  expr: |
    (min by ({{ $k }},field) (mcp_reload:sample{ {{ $s }} })
       == max by ({{ $k }},field) (mcp_reload:sample{ {{ $s }} }))
    and (count by ({{ $k }},field) (mcp_reload:sample{ {{ $s }} })
       == on({{ $p }}) group_left mcp_reload:scrapes{ {{ $s }} })
- record: mcp_reload:active
  expr: |
    group by ({{ $k }},origin,revision) (mcp_reload:sample{ {{ $s }},field="active" } == 1)
- record: mcp_reload:available
  expr: |
    mcp_reload:expected{ {{ $s }} }
    and on({{ $k }}) (count by ({{ $k }}) (mcp_reload:value{ {{ $s }} }) == 6)
    and on({{ $k }}) (count by ({{ $k }}) (mcp_reload:active{ {{ $s }} }) == 1)
    and on({{ $k }}) (mcp_reload:value{ {{ $s }},field="active" } == 1)
    and on({{ $k }}) (mcp_reload:value{ {{ $s }},field="applied" } >= on({{ $p }}) group_left mcp_reload:started{ {{ $s }} })
    and on({{ $k }}) (mcp_reload:value{ {{ $s }},field="checked" } >= on({{ $k }}) mcp_reload:value{ {{ $s }},field="applied" })
    and on({{ $k }}) ((mcp_reload:value{ {{ $s }},field="success" } == 0) or (mcp_reload:value{ {{ $s }},field="success" } == 1))
- record: mcp_reload:current
  expr: |
    mcp_reload:available{ {{ $s }} }
    and on({{ $k }}) ((time() - mcp_reload:value{ {{ $s }},field="checked" })
      <= on(cluster,namespace,workload,component) group_left mcp_reload:check_limit_seconds{ {{ $s }} })
- record: mcp_reload:rejected
  expr: |
    mcp_reload:current{ {{ $s }} } and on({{ $k }}) (mcp_reload:value{ {{ $s }},field="success" } == 0)
- record: mcp_reload:comparison
  expr: |
    (mcp_reload:current{ {{ $s }}, mode="managed" } unless on({{ $k }}) mcp_reload:rejected{ {{ $s }} })
    * on({{ $k }}) group_left(revision) mcp_reload:active{ {{ $s }}, revision!="unavailable" }
    * on(marker) group_left(desired_revision,urgency) mcp_reload:target{ {{ $s }} }
- record: mcp_reload:applied
  expr: |
    mcp_reload:comparison{ {{ $s }} } and on(marker,revision)
      label_replace(mcp_reload:target{ {{ $s }} }, "revision","$1","desired_revision","(.+)")
- record: mcp_reload:pending
  expr: |
    mcp_reload:comparison{ {{ $s }} } unless on({{ $k }}) mcp_reload:applied{ {{ $s }} }
- record: mcp_reload:unobserved
  expr: |
    label_replace((mcp_reload:expected{ {{ $s }} } unless on({{ $p }}) mcp_reload:ready{ {{ $s }} }), "reason","not_ready","","")
    or on({{ $k }}) label_replace((mcp_reload:expected{ {{ $s }} } unless on({{ $p }}) mcp_reload:started{ {{ $s }} }), "reason","start_missing","","")
    or on({{ $k }}) label_replace((mcp_reload:expected{ {{ $s }} } unless on({{ $p }}) mcp_reload:scrapes{ {{ $s }} }), "reason","no_target","","")
    or on({{ $k }}) label_replace((mcp_reload:expected{ {{ $s }} } and on({{ $p }}) ({{ $up }} == 0)), "reason","scrape_failed","","")
    or on({{ $k }}) label_replace((mcp_reload:expected{ {{ $s }} } and on({{ $p }})
      (timestamp({{ $up }}) <= on({{ $p }}) group_left mcp_reload:started{ {{ $s }} })), "reason","before_restart","","")
    or on({{ $k }}) label_replace((mcp_reload:expected{ {{ $s }} } unless on({{ $p }}) mcp_reload:scrape_ok{ {{ $s }} }), "reason","scrape_stale","","")
    or on({{ $k }}) label_replace((mcp_reload:expected{ {{ $s }} } unless on({{ $k }})
      (count by ({{ $k }}) (mcp_reload:sample{ {{ $s }} }) >= on({{ $p }}) group_left() (6 * mcp_reload:scrapes{ {{ $s }} }))), "reason","missing_series","","")
    or on({{ $k }}) label_replace((mcp_reload:expected{ {{ $s }} } unless on({{ $k }}) mcp_reload:available{ {{ $s }} }), "reason","conflict","","")
    or on({{ $k }}) label_replace((mcp_reload:available{ {{ $s }} } unless on({{ $k }}) mcp_reload:current{ {{ $s }} }), "reason","check_stalled","","")
- record: mcp_reload:unknown
  expr: |
    mcp_reload:unobserved{ {{ $s }},mode="managed" }
    or on({{ $k }}) label_replace(((mcp_reload:current{ {{ $s }},mode="managed" } unless on({{ $k }}) mcp_reload:rejected{ {{ $s }} })
        unless on(marker) mcp_reload:target{ {{ $s }} }), "reason","target_missing","","")
    or on({{ $k }}) label_replace(((mcp_reload:current{ {{ $s }},mode="managed" } unless on({{ $k }}) mcp_reload:rejected{ {{ $s }} })
        and on({{ $k }}) mcp_reload:active{ {{ $s }},revision="unavailable" }), "reason","revision_unavailable","","")
- record: mcp_reload:state
  expr: |
    label_replace(mcp_reload:applied{ {{ $s }} }, "state","applied","","")
    or label_replace(mcp_reload:pending{ {{ $s }} }, "state","pending","","")
    or label_replace(mcp_reload:rejected{ {{ $s }},mode="managed" }, "state","rejected","","")
    or label_replace(mcp_reload:unknown{ {{ $s }} }, "state","unknown","","")
- record: mcp_reload:health
  expr: |
    label_replace((mcp_reload:current{ {{ $s }},mode="health" } unless on({{ $k }}) mcp_reload:rejected{ {{ $s }} }), "state","healthy","","")
    or label_replace(mcp_reload:rejected{ {{ $s }},mode="health" }, "state","rejected","","")
    or label_replace(mcp_reload:unobserved{ {{ $s }},mode="health" }, "state","unknown","","")
- record: mcp_reload:reader
  expr: |
    group by ({{ $k }},mode,marker,state,reason) (mcp_reload:state{ {{ $s }} } or mcp_reload:health{ {{ $s }} })
- record: mcp_reload:row
  expr: |
    (mcp_reload:reader{ {{ $s }} }
      * on({{ $k }}) group_left(origin,revision)
        (mcp_reload:active{ {{ $s }} } and on({{ $k }}) mcp_reload:available{ {{ $s }} })
      or on({{ $k }}) mcp_reload:reader{ {{ $s }} })
    * on(marker) group_left(desired_revision,urgency)
      (mcp_reload:target{ {{ $s }} } or on(marker) group by (marker) (mcp_reload:scope{ {{ $s }} }))
- record: mcp_reload:complete
  expr: |
    (mcp_reload:target{ {{ $s }} }
     unless on(marker) (mcp_reload:scope{ {{ $s }},mode="managed" } and on({{ $w }}) mcp_reload:inventory_problem{ {{ $s }} })
     unless on(marker) mcp_reload:state{ {{ $s }},state!="applied" }
     unless on(marker) (mcp_reload:scope{ {{ $s }},mode="managed" }
       unless on({{ $w }},component) mcp_reload:applied{ {{ $s }} }))
    or (0 * mcp_reload:target{ {{ $s }} })
{{- end -}}
