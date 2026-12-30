{{/* Retain only gauges from the latest successful inventory scrape. A stale
     owner, UID or application container start cannot carry over a restart. */}}
{{- define "mcp-gateway.reloadInventory" -}}
{{- $s := .scope -}}
{{- $w := "cluster,namespace,workload" -}}
{{- $p := "cluster,namespace,workload,pod,pod_uid" -}}
{{- $meta := printf "{cluster: %q, namespace: %q}" .cluster .ns -}}
{{- $sources := list
  (list "desired" "kube_deployment_spec_replicas" "deployment" "")
  (list "reported" "kube_deployment_status_replicas" "deployment" "")
  (list "replicaset" "kube_replicaset_owner" "replicaset,owner_name" ",owner_kind=\"Deployment\",owner_is_controller=\"true\"")
  (list "pod" "kube_pod_owner" "pod,uid,owner_name" ",owner_kind=\"ReplicaSet\",owner_is_controller=\"true\"")
  (list "phase" "kube_pod_status_phase" "pod,uid,phase" "")
  (list "ready" "kube_pod_status_ready" "pod,uid" ",condition=\"true\"")
  (list "started" "kube_pod_container_state_started" "pod,uid,container" "")
-}}
{{- range $source := $sources }}
{{- $metric := printf "%s{%s%s}" (index $source 1) $.ksm (index $source 3) }}
- record: mcp_reload:inventory_{{ index $source 0 }}
  expr: |
    max by ({{ index $source 2 }}) (
      {{ $metric }}
      and (timestamp({{ $metric }}) == on(job,service,instance) group_left mcp_reload:inventory_scrape{ {{ $s }} })
    )
  labels: {{ $meta }}
{{- end }}
- record: mcp_reload:workload
  expr: group by ({{ $w }},app_container) (mcp_reload:scope{ {{ $s }} })
{{ range $name := list "desired" "reported" -}}
- record: mcp_reload:{{ $name }}
  expr: |
    max by ({{ $w }}) (label_replace(mcp_reload:inventory_{{ $name }}{ {{ $s }} }, "workload","$1","deployment","(.+)"))
    and on ({{ $w }}) mcp_reload:workload{ {{ $s }} }
{{ end -}}
- record: mcp_reload:replicaset
  expr: |
    group by ({{ $w }},replicaset) (
      label_replace(mcp_reload:inventory_replicaset{ {{ $s }} } == 1, "workload","$1","owner_name","(.+)")
      and on (replicaset) (count by (replicaset) (mcp_reload:inventory_replicaset{ {{ $s }} }) == 1)
    ) and on ({{ $w }}) mcp_reload:workload{ {{ $s }} }
- record: mcp_reload:pod
  expr: |
    group by ({{ $p }}) (
      label_replace(label_replace(
        (mcp_reload:inventory_pod{ {{ $s }} } == 1)
        unless on(pod,uid) (mcp_reload:inventory_phase{ {{ $s }},phase=~"Succeeded|Failed" } == 1),
        "replicaset","$1","owner_name","(.+)"),"pod_uid","$1","uid","(.+)")
      * on (replicaset) group_left(workload) mcp_reload:replicaset{ {{ $s }} }
    )
- record: mcp_reload:ready
  expr: |
    mcp_reload:pod{ {{ $s }} }
    and on(pod,pod_uid) label_replace(
      (mcp_reload:inventory_ready{ {{ $s }} } == 1)
      and on(pod,uid) (mcp_reload:inventory_phase{ {{ $s }},phase="Running" } == 1),
      "pod_uid","$1","uid","(.+)")
- record: mcp_reload:started
  expr: |
    max by ({{ $p }}) (
      label_replace(label_replace(mcp_reload:inventory_started{ {{ $s }} } > 0,
        "pod_uid","$1","uid","(.+)"),"app_container","$1","container","(.+)")
      * on(pod,pod_uid,app_container) group_left(workload)
        (mcp_reload:pod{ {{ $s }} } * on({{ $w }}) group_left(app_container) mcp_reload:workload{ {{ $s }} })
    )
- record: mcp_reload:members
  expr: |
    count by ({{ $w }}) (mcp_reload:pod{ {{ $s }} })
    or (0 * group by ({{ $w }}) (mcp_reload:workload{ {{ $s }} }))
- record: mcp_reload:deficit
  expr: clamp_min(mcp_reload:desired{ {{ $s }} } - mcp_reload:members{ {{ $s }} }, 0)
- record: mcp_reload:inventory_problem
  expr: |
    label_replace((mcp_reload:workload{ {{ $s }} } unless on({{ $w }}) mcp_reload:desired{ {{ $s }} }), "reason","inventory_missing","","")
    or on({{ $w }}) label_replace((mcp_reload:desired{ {{ $s }} } == 0) + 1, "reason","scaled_to_zero","","")
    or on({{ $w }}) label_replace(mcp_reload:deficit{ {{ $s }} } > 0, "reason","replica_deficit","","")
    or on({{ $w }}) label_replace(
      (mcp_reload:workload{ {{ $s }} } unless on({{ $w }}) mcp_reload:reported{ {{ $s }} })
      or (mcp_reload:reported{ {{ $s }} } > mcp_reload:members{ {{ $s }} }), "reason","owner_gap","","")
- record: mcp_reload:expected
  expr: |
    {{- $components := list }}
    {{- range $row := .rows }}{{ $components = append $components $row.component }}{{ end }}
    {{- range $i,$component := uniq $components }}
    {{ if $i }}or {{ end }}(mcp_reload:pod{ {{ $s }} }
      * on({{ $w }}) group_left(component,mode,marker) mcp_reload:scope{ {{ $s }},component="{{ $component }}" })
    {{- end }}
{{- end -}}
