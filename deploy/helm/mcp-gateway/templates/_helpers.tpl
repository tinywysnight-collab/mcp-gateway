{{- /*
Validate top-level platform and authMode choices on every render.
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

{{- define "mcp-gateway.demoRecords" -}}
{{- $owners := .service.demoOwners | default .values.demoOwners -}}
{{- $auto := and (eq .values.authMode "entra") .values.autoDemoRecords -}}
{{- if or $owners $auto -}}
demoTenant: {{ required "entra.tenant required for demo records" .values.entra.tenant | quote }}
{{- if $auto }}
autoDemoRecords: true
{{- end }}
{{- with $owners }}
demoAlex: {{ required "demoOwners.alex required" .alex | quote }}
demoSam: {{ required "demoOwners.sam required" .sam | quote }}
{{- end }}
{{- end }}
{{- end -}}
