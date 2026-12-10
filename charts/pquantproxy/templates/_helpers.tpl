{{/* Names */}}
{{- define "pquantproxy.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "pquantproxy.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
app.kubernetes.io/name: pquantproxy
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Selector labels; call with (dict "root" $ "component" "guard"). */}}
{{- define "pquantproxy.selectorLabels" -}}
app.kubernetes.io/name: pquantproxy
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "pquantproxy.image" -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}

{{/* "true" when any rule enforces. */}}
{{- define "pquantproxy.enforces" -}}
{{- $e := false -}}
{{- if .Values.config -}}
{{- if regexMatch "(?m)mode:\\s*\"?enforce" .Values.config }}{{ $e = true }}{{ end -}}
{{- else -}}
{{- if eq (.Values.policy.default.mode | default "monitor") "enforce" }}{{ $e = true }}{{ end -}}
{{- range .Values.policy.rules }}{{ if eq (.mode | default "") "enforce" }}{{ $e = true }}{{ end }}{{ end -}}
{{- range .Values.guard.routes }}{{ if eq (.mode | default "") "enforce" }}{{ $e = true }}{{ end }}{{ end -}}
{{- end -}}
{{- $e -}}
{{- end -}}

{{/* failure_mode_allow for gateways: auto means true only when nothing enforces. */}}
{{- define "pquantproxy.failOpen" -}}
{{- $f := toString .Values.failureModeAllow -}}
{{- if eq $f "auto" -}}
{{- if eq (include "pquantproxy.enforces" .) "true" }}false{{ else }}true{{ end -}}
{{- else -}}
{{- $f -}}
{{- end -}}
{{- end -}}

{{/* The guard config (pquantproxy config v2). */}}
{{- define "pquantproxy.guardConfig" -}}
{{- if .Values.config -}}
{{ .Values.config }}
{{- else -}}
{{- $front := .Values.guard.front -}}
# Rendered by the pquantproxy Helm chart. To use your own file instead:
#   helm upgrade ... --set-file config=pquantproxy.yaml
version: 2
profile: {{ .Values.profile }}
admin: 0.0.0.0:9090
{{- if .Values.admin.tokenSecret.name }}
admin_token_file: /etc/pquantproxy/admin/{{ .Values.admin.tokenSecret.key }}
{{- end }}
drain_delay: 5s
reload_interval: 10s
{{- if eq $front "inline" }}
listen: 0.0.0.0:8443
tls: {certificates: [{cert: /etc/pquantproxy/tls/tls.crt, key: /etc/pquantproxy/tls/tls.key}]}
{{- else }}
authz:
  grpc_listen: 0.0.0.0:9191
  http_listen: 0.0.0.0:8080
  trusted_proxies: {{ toJson .Values.guard.trustedProxies }}
{{- end }}
idps: {{ toJson .Values.idps }}
policy: {{ toJson .Values.policy }}
decision_log: {path: {{ if .Values.decisionLog.persistence }}/var/log/pquantproxy/decisions.jsonl{{ else }}stdout{{ end }}}
{{- if .Values.guard.routes }}
routes: {{ toJson .Values.guard.routes }}
{{- else if eq $front "inline" }}
routes: [{name: default, role: guard, front: inline, upstreams: {{ toJson .Values.guard.upstreams }}}]
{{- else }}
routes: [{name: default, role: guard, front: authz}]
{{- end }}
{{- end }}
{{- end -}}

{{/* The guard config for a sidecar in the app's pod (sidecar.enabled):
an inline guard in front of sidecar.upstream, same IdPs and policy. */}}
{{- define "pquantproxy.sidecarConfig" -}}
# Rendered by the pquantproxy Helm chart for a guard sidecar.
version: 2
profile: {{ .Values.profile }}
admin: 127.0.0.1:9901
drain_delay: 5s
reload_interval: 10s
listen: 0.0.0.0:{{ .Values.sidecar.port }}
tls: {certificates: [{cert: /etc/pquantproxy/tls/tls.crt, key: /etc/pquantproxy/tls/tls.key}]}
idps: {{ toJson .Values.idps }}
policy: {{ toJson .Values.policy }}
decision_log: {path: stdout}
routes: [{name: sidecar, role: guard, front: inline, upstreams: [{{ toJson .Values.sidecar.upstream }}]}]
{{- end -}}

{{/* Warning shown in NOTES and in the edge config when a rule enforces
and the edge signs with local keys from a Secret. */}}
{{- define "pquantproxy.localKeyWarning" -}}
{{- if and .Values.edge.enabled (eq .Values.signer.type "local") (eq (include "pquantproxy.enforces" .) "true") -}}
WARNING: a rule enforces and the edge signs with local keys kept in a
Kubernetes Secret. Anyone who can read that Secret can sign logins. Use
signer.type aws-kms, vault-transit or vault-kv before you rely on enforce.
{{- end -}}
{{- end -}}

{{/* The edge config. */}}
{{- define "pquantproxy.edgeConfig" -}}
{{- include "pquantproxy.edgeConfigWith" (dict "root" . "what" "edge" "admin" "0.0.0.0:9090" "listen" "0.0.0.0:8443" "upstream" .Values.edge.idpURL "idpName" .Values.edge.idpName "host" .Values.edge.host) }}
{{- end -}}

{{/* Edge config. dict: root, what (comment), admin, listen, upstream, idpName, host. */}}
{{- define "pquantproxy.edgeConfigWith" -}}
{{- $r := .root -}}
{{- $s := $r.Values.signer -}}
# Rendered by the pquantproxy Helm chart ({{ .what }}).
{{- with include "pquantproxy.localKeyWarning" $r }}
{{ . | replace "\n" "\n# " | printf "# %s" }}
{{- end }}
version: 2
profile: {{ $r.Values.profile }}
admin: {{ .admin }}
{{- if and $r.Values.admin.tokenSecret.name (hasPrefix "0.0.0.0" .admin) }}
admin_token_file: /etc/pquantproxy/admin/{{ $r.Values.admin.tokenSecret.key }}
{{- end }}
listen: {{ .listen }}
drain_delay: 5s
reload_interval: 10s
tls: {certificates: [{cert: /etc/pquantproxy/tls/tls.crt, key: /etc/pquantproxy/tls/tls.key}]}
{{- if eq $s.type "local" }}
signer: {type: local, local: {dir: /var/run/pquantproxy/keys}}
{{- else if eq $s.type "aws-kms" }}
signer:
  type: aws-kms
  aws_kms: {key_id: {{ $s.awsKms.keyId | quote }}{{ with $s.awsKms.region }}, region: {{ . | quote }}{{ end }}{{ with $s.awsKms.fallbackKeyId }}, fallback_key_id: {{ . | quote }}{{ end }}{{ with $s.awsKms.roleArn }}, role_arn: {{ . | quote }}{{ end }}}
{{- else }}
signer:
  type: {{ $s.type }}
  vault:
    address: {{ $s.vault.address | quote }}
    {{- if $s.vault.caSecretName }}
    ca: /etc/pquantproxy/vault-ca/ca.crt
    {{- end }}
    auth: {method: kubernetes, role: {{ $s.vault.authRole | quote }}}
    {{- if eq $s.type "vault-transit" }}
    transit: {key: {{ $s.vault.transitKey | quote }}}
    {{- else }}
    {{- $p := splitList "/" $s.vault.kvPath }}
    kv: {mount: {{ first $p | quote }}, path: {{ rest $p | join "/" | quote }}}
    {{- end }}
{{- end }}
keyset:
  publish:
    {{- if $r.Values.keyset.signedSecretName }}
    root: {file: /etc/pquantproxy/root/keyset.json}
    {{- else }}
    root: {type: local, dir: /var/run/pquantproxy/root}
    {{- end }}
idps: [{name: {{ .idpName | quote }}}]
decision_log: {path: stdout}
routes:
  - name: edge
    role: edge
    idp: {{ .idpName | quote }}
    {{- with .host }}
    match: {host: {{ . | quote }}}
    {{- end }}
    upstreams: [{{ .upstream | quote }}]
{{- end -}}

{{/* Topology spread for a component. */}}
{{- define "pquantproxy.spread" -}}
{{- $key := "" -}}
{{- if eq .root.Values.guard.topologySpread "zone" }}{{ $key = "topology.kubernetes.io/zone" }}{{ end -}}
{{- if eq .root.Values.guard.topologySpread "hostname" }}{{ $key = "kubernetes.io/hostname" }}{{ end -}}
{{- if $key }}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: {{ $key }}
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels:
        {{- include "pquantproxy.selectorLabels" . | nindent 8 }}
{{- end }}
{{- end -}}

{{/* Shared container settings. */}}
{{- define "pquantproxy.lifecycle" -}}
{{- if semverCompare ">=1.30.0-0" .Capabilities.KubeVersion.Version }}
lifecycle:
  # Leave the Service endpoints before draining starts.
  preStop:
    sleep: {seconds: 5}
{{- end }}
{{- end -}}

{{- define "pquantproxy.memoryEnv" -}}
{{- if .resources.limits.memory }}
- name: PQUANTPROXY_MEMORY_LIMIT_MIB
  valueFrom:
    resourceFieldRef: {resource: limits.memory, divisor: 1Mi}
{{- end }}
{{- end -}}

{{- define "pquantproxy.keysSecret" -}}
{{- if .Values.signer.local.keys -}}
{{ include "pquantproxy.fullname" . }}-keys
{{- else -}}
{{ required "signer.local.secretName or signer.local.keys is required with signer.type=local" .Values.signer.local.secretName }}
{{- end -}}
{{- end -}}
