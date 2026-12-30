{{- define "mcp-gateway.positiveDurationSeconds" -}}
{{- $raw := (toString .) -}}
{{- if regexMatch "^[1-9][0-9]{0,6}[smh]$" $raw -}}
{{- mul (int (regexFind "^[0-9]+" $raw)) (get (dict "s" 1 "m" 60 "h" 3600) (regexFind "[smh]$" $raw)) -}}
{{- else -}}
{{- fail (printf "invalid duration %q: expected positive whole duration in s, m, or h" $raw) -}}
{{- end -}}
{{- end -}}

{{- /*
Validate top-level platform, authMode, and graceful drain choices on every render.
*/ -}}
{{- define "mcp-gateway.validate" -}}
{{- if and .Values.localAuth.usersSecret .Values.localAuth.usersConfigMap.create -}}
{{- fail "choose localAuth.usersSecret or usersConfigMap.create" -}}
{{- end -}}
{{- if not (or (eq .Values.platform "k8s") (eq .Values.platform "eks")) -}}
{{- fail (printf "Unsupported platform %q: expected \"k8s\" or \"eks\"" .Values.platform) -}}
{{- end -}}
{{- if not (or (eq .Values.authMode "local") (eq .Values.authMode "entra")) -}}
{{- fail (printf "Unsupported authMode %q: expected \"local\" or \"entra\"" .Values.authMode) -}}
{{- end -}}
{{- if and (eq .Values.platform "eks") (eq .Values.authMode "local") -}}
{{- fail "authMode \"local\" is for development only and is not allowed on platform \"eks\"" -}}
{{- end -}}
{{- $gw := .Values.workloads.gateway -}}
{{- $gwDrainRaw := "15s" -}}
{{- if and (hasKey $gw "drainDelay") (not (kindIs "invalid" $gw.drainDelay)) (ne (toString $gw.drainDelay) "") -}}
{{- $gwDrainRaw = toString $gw.drainDelay -}}
{{- end -}}
{{- $gwShutRaw := "20s" -}}
{{- if and (hasKey $gw "shutdownTimeout") (not (kindIs "invalid" $gw.shutdownTimeout)) (ne (toString $gw.shutdownTimeout) "") -}}
{{- $gwShutRaw = toString $gw.shutdownTimeout -}}
{{- end -}}
{{- $gwDrain := include "mcp-gateway.positiveDurationSeconds" $gwDrainRaw | int -}}
{{- $gwShut := include "mcp-gateway.positiveDurationSeconds" $gwShutRaw | int -}}
{{- $gwGrace := 45 -}}
{{- if and (hasKey $gw "terminationGracePeriodSeconds") (not (kindIs "invalid" $gw.terminationGracePeriodSeconds)) -}}
{{- $gwGrace = int $gw.terminationGracePeriodSeconds -}}
{{- end -}}
{{- if le $gwGrace (int (add $gwDrain $gwShut)) -}}
{{- fail (printf "workloads.gateway.terminationGracePeriodSeconds (%ds) must exceed drainDelay (%ds) + shutdownTimeout (%ds)" $gwGrace $gwDrain $gwShut) -}}
{{- end -}}
{{- range $wKey, $svc := dict "mcpNotes" .Values.workloads.mcpNotes "mcpProjects" .Values.workloads.mcpProjects "restProfile" .Values.workloads.restProfile "restReports" .Values.workloads.restReports -}}
{{- if $svc.enabled -}}
{{- $svcDrainRaw := "5s" -}}
{{- if and (hasKey $svc "drainDelay") (not (kindIs "invalid" $svc.drainDelay)) (ne (toString $svc.drainDelay) "") -}}
{{- $svcDrainRaw = toString $svc.drainDelay -}}
{{- end -}}
{{- $svcDrain := include "mcp-gateway.positiveDurationSeconds" $svcDrainRaw | int -}}
{{- $svcGrace := 30 -}}
{{- if and (hasKey $svc "terminationGracePeriodSeconds") (not (kindIs "invalid" $svc.terminationGracePeriodSeconds)) -}}
{{- $svcGrace = int $svc.terminationGracePeriodSeconds -}}
{{- end -}}
{{- if le $svcGrace (int (add $svcDrain 10)) -}}
{{- fail (printf "workloads.%s.terminationGracePeriodSeconds (%ds) must exceed drainDelay (%ds) + shutdownTimeout (10s)" $wKey $svcGrace $svcDrain) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if .Values.workloads.a2ui.enabled -}}
{{- $a2ui := .Values.workloads.a2ui -}}
{{- $a2uiGrace := 45 -}}
{{- if and (hasKey $a2ui "terminationGracePeriodSeconds") (not (kindIs "invalid" $a2ui.terminationGracePeriodSeconds)) -}}
{{- $a2uiGrace = int $a2ui.terminationGracePeriodSeconds -}}
{{- end -}}
{{- if le $a2uiGrace 0 -}}
{{- fail "workloads.a2ui.terminationGracePeriodSeconds must be greater than 0" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
True when using cert-manager single-secret TLS bundles on k8s.
*/ -}}
{{- define "mcp-gateway.useCertManager" -}}
{{- if and (eq .Values.platform "k8s") .Values.k8s.certManager.enabled -}}true{{- end -}}
{{- end -}}

{{- /*
True when generating ExternalSecret resources for EKS.
*/ -}}
{{- define "mcp-gateway.useExternalSecrets" -}}
{{- if and (eq .Values.platform "eks") .Values.eks.externalSecrets.enabled -}}true{{- end -}}
{{- end -}}

{{- /*
Render the /etc/mtls volume for a service.
- k8s + cert-manager: single Secret containing ca.crt, tls.crt, tls.key.
- eks (or k8s without cert-manager): projected volume combining 3 Secrets (cert, key, enterprise-ca).
*/ -}}
{{- define "mcp-gateway.mtlsVolume" -}}
{{- $root := .root -}}
{{- $tls := .tls -}}
- name: mtls
{{- if include "mcp-gateway.useCertManager" $root }}
  secret:
    secretName: {{ $tls.combinedSecret }}
    defaultMode: 0440
{{- else }}
  projected:
    defaultMode: 0440
    sources:
      - secret:
          name: {{ $tls.certSecret }}
          items:
            - key: tls.crt
              path: tls.crt
      - secret:
          name: {{ $tls.keySecret }}
          items:
            - key: tls.key
              path: tls.key
      - secret:
          name: {{ $root.Values.secrets.enterpriseCA }}
          items:
            - key: ca.crt
              path: ca.crt
{{- end }}
{{- end -}}

{{- /*
Render ServiceMonitor tlsConfig pointing to either cert-manager's combined Secret
or the 3 separate observability Secrets (enterprise-ca, prometheus-scrape-cert, prometheus-scrape-key).
*/ -}}
{{- define "mcp-gateway.monitorTLSConfig" -}}
{{- $root := .root -}}
{{- $serverName := .serverName -}}
serverName: {{ $serverName }}
{{- if include "mcp-gateway.useCertManager" $root }}
ca:
  secret:
    name: {{ $root.Values.secrets.prometheusCombinedTLS }}
    key: ca.crt
cert:
  secret:
    name: {{ $root.Values.secrets.prometheusCombinedTLS }}
    key: tls.crt
keySecret:
  name: {{ $root.Values.secrets.prometheusCombinedTLS }}
  key: tls.key
{{- else }}
ca:
  secret:
    name: {{ $root.Values.secrets.enterpriseCA }}
    key: ca.crt
cert:
  secret:
    name: {{ $root.Values.secrets.prometheusCert }}
    key: tls.crt
keySecret:
  name: {{ $root.Values.secrets.prometheusKey }}
  key: tls.key
{{- end }}
{{- end -}}

{{- /*
Shared pod/container security settings required across all workloads.
*/ -}}
{{- define "mcp-gateway.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
fsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "mcp-gateway.containerSecurityContext" -}}
readOnlyRootFilesystem: true
allowPrivilegeEscalation: false
capabilities:
  drop:
    - ALL
{{- end -}}

{{- /*
Validate and extract the integer TCP port from a demo workload's healthListen address.
Only wildcard bind addresses (:port, 0.0.0.0:port, [::]:port) on a non-conflicting port are permitted
so kubelet Pod-IP httpGet probes reach the listener without colliding with mTLS (8443) or metrics (9090).
*/ -}}
{{- define "mcp-gateway.healthPort" -}}
{{- $hl := (.healthListen | default ":8081") -}}
{{- if not (regexMatch "^(0\\.0\\.0\\.0|\\[::\\])?:[0-9]{1,5}$" $hl) -}}
{{- fail (printf "invalid healthListen %q: expected :port, 0.0.0.0:port, or [::]:port" $hl) -}}
{{- end -}}
{{- $port := atoi (regexReplaceAll "^.*:([0-9]+)$" $hl "${1}") -}}
{{- if or (lt $port 1) (gt $port 65535) (eq $port 8443) (eq $port 9090) -}}
{{- fail (printf "invalid healthListen port %d in %q: expected 1..65535 excluding 8443 and 9090" $port $hl) -}}
{{- end -}}
{{- printf "%d" $port -}}
{{- end -}}
