{{/*
Expand the name of the chart.
*/}}
{{- define "github-sts.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "github-sts.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "github-sts.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "github-sts.labels" -}}
helm.sh/chart: {{ include "github-sts.chart" . }}
{{ include "github-sts.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "github-sts.selectorLabels" -}}
app.kubernetes.io/name: {{ include "github-sts.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use.
*/}}
{{- define "github-sts.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "github-sts.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Return the proper image name.
When `image.digest` is set, pin by digest (`repo@sha256:...`) and ignore the
tag — digest pinning is required by tools like cosign / Kyverno verifyImages
and is what `kubectl describe` ends up resolving to anyway.
*/}}
{{- define "github-sts.image" -}}
{{- $repo := .Values.image.repository -}}
{{- if .Values.image.registry -}}
{{- $repo = printf "%s/%s" .Values.image.registry .Values.image.repository -}}
{{- end -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" $repo .Values.image.digest -}}
{{- else -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}
{{- end }}

{{/*
Return true if at least one GitHub App is configured.
*/}}
{{- define "github-sts.hasApps" -}}
{{- if .Values.github.apps -}}
true
{{- end -}}
{{- end }}

{{/*
Whether client certificate verification (mTLS) is active. Client auth only
means anything once the server is serving TLS.
*/}}
{{- define "github-sts.mtlsEnabled" -}}
{{- if and .Values.tls.enabled .Values.tls.clientAuth.enabled -}}
true
{{- end -}}
{{- end }}

{{/*
Name of the container/Service port. Mesh implementations and some ingress
controllers infer the wire protocol from this name, so it follows the scheme
the pod actually serves.
*/}}
{{- define "github-sts.portName" -}}
{{- if .Values.tls.enabled -}}
https
{{- else -}}
http
{{- end -}}
{{- end }}

{{/*
URL scheme clients should use to reach the pod.
*/}}
{{- define "github-sts.scheme" -}}
{{- if .Values.tls.enabled -}}
https
{{- else -}}
http
{{- end -}}
{{- end }}

{{/*
Absolute path of a TLS file inside the container, given the key it is
projected under.
*/}}
{{- define "github-sts.tlsPath" -}}
{{- printf "%s/%s" (trimSuffix "/" .ctx.Values.tls.mountPath) .key -}}
{{- end }}

{{/*
Secret holding the client CA bundle. Falls back to the serving certificate's
Secret, which is where cert-manager writes `ca.crt` by default.
*/}}
{{- define "github-sts.clientCASecret" -}}
{{- .Values.tls.clientAuth.existingSecret | default .Values.tls.existingSecret -}}
{{- end }}

{{/*
Resolved probe transport: httpGet or tcpSocket.
*/}}
{{- define "github-sts.probeMode" -}}
{{- $mode := .Values.probes.mode | default "auto" -}}
{{- if eq $mode "auto" -}}
{{- if include "github-sts.mtlsEnabled" . -}}
tcpSocket
{{- else -}}
httpGet
{{- end -}}
{{- else -}}
{{- $mode -}}
{{- end -}}
{{- end }}

{{/*
Probe action block for a given path. Emits a tcpSocket probe when the listener
requires a client certificate the kubelet cannot provide.
Usage: {{ include "github-sts.probeAction" (dict "ctx" $ "path" "/ready") }}
*/}}
{{- define "github-sts.probeAction" -}}
{{- $ctx := .ctx -}}
{{- if eq (include "github-sts.probeMode" $ctx) "tcpSocket" -}}
tcpSocket:
  port: {{ include "github-sts.portName" $ctx }}
{{- else -}}
httpGet:
  path: {{ .path }}
  port: {{ include "github-sts.portName" $ctx }}
  {{- if $ctx.Values.tls.enabled }}
  scheme: HTTPS
  {{- end }}
  {{- if .headerToken }}
  httpHeaders:
    - name: Authorization
      value: {{ printf "Bearer %s" .headerToken | quote }}
  {{- end }}
{{- end -}}
{{- end }}

{{/* Effective inline metrics token, including the deprecated values key. */}}
{{- define "github-sts.endpointAuthMetricsToken" -}}
{{- .Values.endpointAuth.metricsToken | default .Values.metrics.authToken -}}
{{- end }}

{{/*
Whether an endpoint is authenticated. An inline token is proof on its own,
because the chart writes the Secret itself. An `existingSecret` is opaque to
the chart, so the key names stand in for its contents: a non-empty key asserts
the token is there, and clearing a key says this Secret carries no token for
that endpoint. That distinction matters for the monitors — the Prometheus
Operator rejects a `bearerTokenSecret` whose key is missing, so guessing a key
into an external Secret breaks scraping outright.
*/}}
{{- define "github-sts.healthEndpointAuthEnabled" -}}
{{- if or .Values.endpointAuth.healthToken (and .Values.endpointAuth.existingSecret .Values.endpointAuth.healthKey) -}}
true
{{- end -}}
{{- end }}

{{- define "github-sts.metricsEndpointAuthEnabled" -}}
{{- if or (include "github-sts.endpointAuthMetricsToken" .) (and .Values.endpointAuth.existingSecret .Values.endpointAuth.metricsKey) -}}
true
{{- end -}}
{{- end }}

{{/* Whether any endpoint token source is configured. */}}
{{- define "github-sts.endpointAuthEnabled" -}}
{{- if or (include "github-sts.healthEndpointAuthEnabled" .) (include "github-sts.metricsEndpointAuthEnabled" .) -}}
true
{{- end -}}
{{- end }}

{{/* Render an endpoint-auth Secret only for inline token values. */}}
{{- define "github-sts.createEndpointAuthSecret" -}}
{{- if and (not .Values.endpointAuth.existingSecret) (or .Values.endpointAuth.healthToken (include "github-sts.endpointAuthMetricsToken" .)) -}}
true
{{- end -}}
{{- end }}

{{/* Secret containing endpoint bearer tokens. */}}
{{- define "github-sts.endpointAuthSecretName" -}}
{{- .Values.endpointAuth.existingSecret | default (printf "%s-endpoint-auth" (include "github-sts.fullname" .)) -}}
{{- end }}

{{/* Reject ambiguous endpoint-auth values and impossible liveness probes. */}}
{{- define "github-sts.validateEndpointAuth" -}}
{{- if and .Values.metrics.authToken .Values.endpointAuth.metricsToken -}}
{{- fail "metrics.authToken is deprecated and conflicts with endpointAuth.metricsToken — set only endpointAuth.metricsToken" -}}
{{- end -}}
{{- if and .Values.metrics.authToken .Values.endpointAuth.existingSecret -}}
{{- fail "metrics.authToken is deprecated and cannot be combined with endpointAuth.existingSecret — move the token into that Secret under endpointAuth.metricsKey and clear metrics.authToken" -}}
{{- end -}}
{{- if and (include "github-sts.healthEndpointAuthEnabled" .) (not .Values.endpointAuth.healthToken) .Values.probes.liveness.enabled (eq (include "github-sts.probeMode" .) "httpGet") -}}
{{- fail "endpointAuth.existingSecret cannot supply the liveness HTTP header — set endpointAuth.healthToken inline, clear endpointAuth.healthKey if that Secret holds no health token, or set probes.mode to tcpSocket" -}}
{{- end -}}
{{- if and .Values.endpointAuth.healthToken (not .Values.endpointAuth.healthKey) -}}
{{- fail "endpointAuth.healthToken needs endpointAuth.healthKey to name the Secret key holding it" -}}
{{- end -}}
{{- if and (include "github-sts.endpointAuthMetricsToken" .) (not .Values.endpointAuth.metricsKey) -}}
{{- fail "endpointAuth.metricsToken needs endpointAuth.metricsKey to name the Secret key holding it" -}}
{{- end -}}
{{- if and .Values.endpointAuth.existingSecret (not .Values.endpointAuth.healthKey) (not .Values.endpointAuth.metricsKey) -}}
{{- fail "endpointAuth.existingSecret has no effect with both endpointAuth.healthKey and endpointAuth.metricsKey cleared — name at least one key the Secret holds" -}}
{{- end -}}
{{- end }}

{{/*
Fail fast on TLS settings the application would reject at startup, or that
would leave the pod unable to serve at all. Rendering an invalid config into a
running release is worse than failing the upgrade.
*/}}
{{- define "github-sts.validateTls" -}}
{{- $tls := .Values.tls -}}
{{- if $tls.enabled -}}
{{- if not $tls.existingSecret -}}
{{- fail "tls.enabled requires tls.existingSecret — the chart does not generate certificates" -}}
{{- end -}}
{{- if not (has ($tls.minVersion | toString) (list "1.2" "1.3")) -}}
{{- fail (printf "tls.minVersion must be \"1.2\" or \"1.3\" (got %q)" ($tls.minVersion | toString)) -}}
{{- end -}}
{{- if and (eq ($tls.minVersion | toString) "1.3") $tls.cipherSuites -}}
{{- fail "tls.cipherSuites has no effect with tls.minVersion \"1.3\" and is rejected by github-sts — leave it empty" -}}
{{- end -}}
{{- if and $tls.clientAuth.enabled (not (include "github-sts.clientCASecret" .)) -}}
{{- fail "tls.clientAuth.enabled requires tls.clientAuth.existingSecret (or tls.existingSecret) to hold the client CA bundle" -}}
{{- end -}}
{{- else if $tls.clientAuth.enabled -}}
{{- fail "tls.clientAuth.enabled requires tls.enabled — client certificates can only be verified on a TLS listener" -}}
{{- end -}}
{{- if not (has (.Values.probes.mode | default "auto") (list "auto" "httpGet" "tcpSocket")) -}}
{{- fail (printf "probes.mode must be one of auto, httpGet, tcpSocket (got %q)" .Values.probes.mode) -}}
{{- end -}}
{{- end }}

{{/*
Fail fast when replay protection is per pod and more than one pod can run: with
jti.backend memory each pod remembers only the tokens it saw, so a captured OIDC
token is replayed once per pod. Require redis or a single pod (ADR 0006).
*/}}
{{- define "github-sts.validateJti" -}}
{{- $maxPods := ternary .Values.autoscaling.maxReplicas .Values.replicaCount .Values.autoscaling.enabled | int -}}
{{- if and (eq .Values.jti.backend "memory") (gt $maxPods 1) -}}
{{- fail (printf "jti.backend \"memory\" keeps replay protection per pod, but this release can run %d pods — set jti.backend: redis, or set replicaCount: 1 with autoscaling.enabled: false" $maxPods) -}}
{{- end -}}
{{- end }}

{{/*
Whether to render the `helm test` hook pods. mTLS turns them off: the hook pods
carry no client certificate, so every request would be rejected during the
handshake and `helm test` would always fail.
*/}}
{{- define "github-sts.renderTests" -}}
{{- if and .Values.tests.enabled (not (include "github-sts.mtlsEnabled" .)) -}}
true
{{- end -}}
{{- end }}

{{/*
Shell snippet for the test hook pods that puts the response body in $RESPONSE.
Prefers curl when the image ships it and falls back to BusyBox wget, so the
image can be swapped without editing the templates. Certificate verification is
skipped: the Service DNS name rarely matches the SAN of a cert issued for the
public ingress hostname, and these hooks assert the endpoint answers, not the
identity of the certificate.
Usage: {{ include "github-sts.testFetch" (dict "ctx" $ "path" "/health") }}
*/}}
{{- define "github-sts.testFetch" -}}
{{- $ctx := .ctx -}}
{{- $url := printf "%s://%s:%v%s" (include "github-sts.scheme" $ctx) (include "github-sts.fullname" $ctx) $ctx.Values.service.port .path -}}
URL="{{ $url }}"
AUTH=""
if [ -n "${STS_TEST_TOKEN:-}" ]; then AUTH="Authorization: Bearer ${STS_TEST_TOKEN}"; fi
if command -v curl >/dev/null 2>&1; then
  RESPONSE=$(curl -fsS {{ if $ctx.Values.tls.enabled }}-k {{ end }}${AUTH:+-H "$AUTH"} "$URL")
else
  RESPONSE=$(wget -qO- {{ if $ctx.Values.tls.enabled }}--no-check-certificate {{ end }}${AUTH:+--header="$AUTH"} "$URL")
fi
{{- end }}

{{/*
Normalized instance list for one logical app. An app is backed either by a
single GitHub App (`appId` / `existingSecret`) or by a pool of several
(`instances`); the server treats the first form as a pool of one, and so does
this helper, so every template iterates one shape instead of branching.

Each element carries the private key's location in both forms the templates
need: `relPath` for the volume item, `keyPath` for the ConfigMap. An instance
whose key stays in a vault carries `signer` instead, and no location at all:
nothing is mounted for it.

Pool members get their own `<appId>/` directory under the app mount. The
directory is keyed on `appId` rather than the instance name because `appId` is
what the server requires to be unique within a pool, and because an instance
name may legally contain `/`, which would turn one path segment into two.

Usage:
  {{ include "github-sts.appInstances" (dict "name" $appName "app" $appConfig) | fromYamlArray }}
*/}}
{{- define "github-sts.appInstances" -}}
{{- $mountPath := printf "/etc/github-sts/apps/%s" .name -}}
{{- $app := .app -}}
{{- if $app.instances -}}
{{- range $app.instances }}
{{- $appID := .appId | int64 }}
- name: {{ .name | default (printf "%d" $appID) | quote }}
  appId: {{ $appID }}
  {{- include "github-sts.instanceKeySource" (dict "inst" . "dir" (printf "%s/%d" $mountPath $appID) "relDir" (printf "%d/" $appID)) | nindent 2 }}
{{- end }}
{{- else -}}
{{- $appID := $app.appId | int64 }}
- name: {{ printf "%d" $appID | quote }}
  appId: {{ $appID }}
  {{- include "github-sts.instanceKeySource" (dict "inst" $app "dir" $mountPath "relDir" "") | nindent 2 }}
{{- end -}}
{{- end }}

{{/*
The key source fields of one appInstances element: `signer` for a key held in a
vault, or the Secret and the two paths of a mounted PEM. `dir` is the directory
the key lands in inside the container, `relDir` the same directory relative to
the app mount.
*/}}
{{- define "github-sts.instanceKeySource" -}}
{{- $inst := .inst -}}
{{- if include "github-sts.hasSigner" $inst -}}
signer:
  cloudIdentity: {{ $inst.signer.cloudIdentity | default "" | quote }}
  keyId: {{ $inst.signer.keyId | default "" | quote }}
{{- else -}}
{{- $secretKey := $inst.secretPrivateKeyKey | default "github-app-private-key" -}}
existingSecret: {{ $inst.existingSecret | quote }}
secretKey: {{ $secretKey | quote }}
relPath: {{ printf "%s%s" .relDir $secretKey | quote }}
keyPath: {{ printf "%s/%s" .dir $secretKey | quote }}
{{- end -}}
{{- end }}

{{/*
The server's key source for one appInstances element: the mounted PEM's path,
or the signer that names a key in a vault and the cloud identity that signs
with it. The `signer` key is rendered only when set, so a release that never
uses one stays loadable on an image older than 0.1.3, which rejects the key
outright.
*/}}
{{- define "github-sts.configKeySource" -}}
{{- if .signer -}}
signer:
  cloud_identity: {{ .signer.cloudIdentity | quote }}
  key_id: {{ .signer.keyId | quote }}
{{- else -}}
private_key_path: {{ .keyPath | quote }}
{{- end -}}
{{- end }}

{{/*
Whether an app entry or a pool instance names a key held in a vault. Any
field counts, as on the server, so a half-written signer is reported as such
rather than read as a missing key source.
*/}}
{{- define "github-sts.hasSigner" -}}
{{- $s := .signer | default dict -}}
{{- if or $s.cloudIdentity $s.keyId -}}
true
{{- end -}}
{{- end }}

{{/*
Whether an app has a private key to mount. An app whose keys all stay in a vault
gets no volume and no mount.
Usage: {{ include "github-sts.appMountsKeys" (dict "name" $appName "app" $appConfig) }}
*/}}
{{- define "github-sts.appMountsKeys" -}}
{{- range include "github-sts.appInstances" . | fromYamlArray -}}
{{- if not .signer -}}
true
{{- end -}}
{{- end -}}
{{- end }}

{{/*
Every instance of every app that signs in a vault, as a list of
`{app, instance, cloudIdentity, keyId, provider}`, in app name order.
`provider` is the cloud of the `cloudIdentities` entry the signer names, and
empty when that entry is missing or names no cloud.
*/}}
{{- define "github-sts.signers" -}}
{{- $identities := .Values.cloudIdentities | default dict -}}
{{- range $appName, $app := .Values.github.apps -}}
{{- range $inst := include "github-sts.appInstances" (dict "name" $appName "app" $app) | fromYamlArray -}}
{{- with $inst.signer }}
{{- $identity := get $identities (.cloudIdentity | toString) | default dict }}
- app: {{ $appName | quote }}
  instance: {{ $inst.name | quote }}
  cloudIdentity: {{ .cloudIdentity | quote }}
  keyId: {{ .keyId | quote }}
  provider: {{ if $identity.azure }}"azure"{{ else if $identity.vault }}"vault"{{ else }}""{{ end }}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
The Azure identities the pod signs as, by name and in name order, each as
`{name, clientId, tenantId}`. Only identities a signer names count: NOTES
lists their federated credentials.
*/}}
{{- define "github-sts.azureIdentities" -}}
{{- $names := list -}}
{{- range include "github-sts.signers" . | fromYamlArray -}}
{{- if eq .provider "azure" -}}
{{- $names = append $names .cloudIdentity -}}
{{- end -}}
{{- end -}}
{{- range $name := $names | uniq | sortAlpha }}
{{- $az := (get $.Values.cloudIdentities $name).azure }}
- name: {{ $name | quote }}
  clientId: {{ $az.clientId | quote }}
  tenantId: {{ $az.tenantId | quote }}
{{- end -}}
{{- end }}

{{/*
Whether any app signs with Azure Key Vault. The projected token is rendered
only then: a token Microsoft Entra ID would exchange, in a pod that never uses
it, is credential material with no legitimate use.
*/}}
{{- define "github-sts.azureSignerEnabled" -}}
{{- range include "github-sts.signers" . | fromYamlArray -}}
{{- if eq .provider "azure" -}}
true
{{- end -}}
{{- end -}}
{{- end }}

{{/* Directory the projected Azure federated token is mounted at. */}}
{{- define "github-sts.azureTokenDir" -}}
/var/run/secrets/github-sts-azure
{{- end }}

{{/*
The Vault identities the pod signs as, by name and in name order, each as
`{name, address, authMount, role, audience, tokenPath, signPaths}`.
`tokenPath` is where the identity's token lands under `github-sts.vaultTokenDir`,
and `signPaths` are the Vault paths its keys sign at, the only ones its role's
policy has to allow.
*/}}
{{- define "github-sts.vaultIdentities" -}}
{{- $paths := dict -}}
{{- range include "github-sts.signers" . | fromYamlArray -}}
{{- if eq .provider "vault" -}}
{{- $sign := regexReplaceAll "^(.*)/keys/" .keyId "${1}/sign/" -}}
{{- $_ := set $paths .cloudIdentity (append (get $paths .cloudIdentity | default list) $sign) -}}
{{- end -}}
{{- end -}}
{{- range $name := keys $paths | sortAlpha }}
{{- $v := (get $.Values.cloudIdentities $name).vault }}
- name: {{ $name | quote }}
  address: {{ $v.address | quote }}
  authMount: {{ $v.authMount | quote }}
  role: {{ $v.role | quote }}
  audience: {{ $v.audience | quote }}
  tokenPath: {{ printf "%s/token" $name | quote }}
  signPaths: {{ get $paths $name | uniq | sortAlpha | toJson }}
{{- end -}}
{{- end }}

{{/*
Directory the projected Vault login tokens are mounted at. Each identity has
its own subdirectory, because each role expects its own audience.
*/}}
{{- define "github-sts.vaultTokenDir" -}}
/var/run/secrets/github-sts-vault
{{- end }}

{{/*
Where the pod has to reach Vault, once per address, as `{host, port}`, or
`{cidr, port}` for an address that is an IP, which no hostname rule matches.
*/}}
{{- define "github-sts.vaultEndpoints" -}}
{{- $endpoints := list -}}
{{- range include "github-sts.vaultIdentities" . | fromYamlArray -}}
{{- $authority := (urlParse .address).host | lower -}}
{{- $port := regexFind ":[0-9]+$" $authority | trimPrefix ":" | default "443" -}}
{{- $host := regexReplaceAll ":[0-9]+$" $authority "" | trimPrefix "[" | trimSuffix "]" -}}
{{- if contains ":" $host -}}
{{- $endpoints = append $endpoints (dict "cidr" (printf "%s/128" $host) "port" $port) -}}
{{- else if regexMatch "^[0-9]+(\\.[0-9]+){3}$" $host -}}
{{- $endpoints = append $endpoints (dict "cidr" (printf "%s/32" $host) "port" $port) -}}
{{- else -}}
{{- $endpoints = append $endpoints (dict "host" $host "port" $port) -}}
{{- end -}}
{{- end -}}
{{- $endpoints | uniq | toYaml -}}
{{- end }}

{{/*
Hosts the pod has to reach to sign in Azure: the vault of every `signer.keyId`
of an Azure identity, and the Microsoft Entra ID token endpoint where the pod
exchanges its token for each one. Vault's are in `github-sts.vaultEndpoints`.
*/}}
{{- define "github-sts.signerHosts" -}}
{{- $hosts := list -}}
{{- range include "github-sts.signers" . | fromYamlArray -}}
{{- if eq .provider "azure" -}}
{{- $host := regexReplaceAll ":[0-9]+$" ((urlParse .keyId).host | default "") "" -}}
{{- if $host -}}
{{- $hosts = append $hosts $host -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if include "github-sts.azureSignerEnabled" . -}}
{{- $hosts = append $hosts "login.microsoftonline.com" -}}
{{- end -}}
{{- $hosts | uniq | toYaml -}}
{{- end }}

{{/*
Whether any configured app is backed by a pool of instances.
*/}}
{{- define "github-sts.hasPooledApp" -}}
{{- range $appName, $app := .Values.github.apps -}}
{{- if $app.instances -}}
true
{{- end -}}
{{- end -}}
{{- end }}

{{/*
Fail fast on app configurations the server would reject at startup, or that
would render a Deployment referencing a Secret by an empty name. These mirror
the server's own validation: catching them at `helm upgrade` keeps a bad value
out of a running release instead of turning it into a CrashLoopBackOff.
*/}}
{{- define "github-sts.validateApps" -}}
{{- range $appName, $app := .Values.github.apps -}}
{{- $hasPool := gt (len ($app.instances | default list)) 0 -}}
{{- $hasFlat := or $app.appId $app.existingSecret $app.secretPrivateKeyKey (include "github-sts.hasSigner" $app) -}}
{{- if and $hasPool $hasFlat -}}
{{- fail (printf "github.apps.%s: appId/existingSecret/secretPrivateKeyKey/signer and instances are mutually exclusive — a pooled app carries its credentials per instance" $appName) -}}
{{- end -}}
{{- if not (or $hasPool $hasFlat) -}}
{{- fail (printf "github.apps.%s: set appId and existingSecret or signer (one GitHub App), or instances (a pool of several)" $appName) -}}
{{- end -}}
{{- if $hasPool -}}
{{- $seenID := dict -}}
{{- $seenName := dict -}}
{{- range $i, $inst := $app.instances -}}
{{- $label := $inst.name | default (printf "#%d" $i) -}}
{{- if not $inst.appId -}}
{{- fail (printf "github.apps.%s.instances[%d]: appId is required" $appName $i) -}}
{{- end -}}
{{- include "github-sts.validateKeySource" (dict "prefix" (printf "github.apps.%s: instance %s" $appName $label) "src" $inst "ctx" $) -}}
{{- if $inst.name -}}
{{- if gt (len $inst.name) 100 -}}
{{- fail (printf "github.apps.%s: instance %s: name exceeds maximum length of 100 (it becomes a Prometheus label value)" $appName $label) -}}
{{- end -}}
{{- if not (regexMatch "^[a-zA-Z0-9._/-]+$" $inst.name) -}}
{{- fail (printf "github.apps.%s: instance %s: name must match [a-zA-Z0-9._/-]+ (it becomes a Prometheus label value)" $appName $label) -}}
{{- end -}}
{{- end -}}
{{- $id := printf "%d" ($inst.appId | int64) -}}
{{- if hasKey $seenID $id -}}
{{- fail (printf "github.apps.%s: duplicate appId %s within pool (instances %s and %s)" $appName $id (get $seenID $id) $label) -}}
{{- end -}}
{{- $_ := set $seenID $id $label -}}
{{- $effective := $inst.name | default $id -}}
{{- if hasKey $seenName $effective -}}
{{- fail (printf "github.apps.%s: instance name %q used by both instances %s and %s" $appName $effective (get $seenName $effective) $label) -}}
{{- end -}}
{{- $_ := set $seenName $effective $label -}}
{{- end -}}
{{- else -}}
{{- if not $app.appId -}}
{{- fail (printf "github.apps.%s: appId is required" $appName) -}}
{{- end -}}
{{- include "github-sts.validateKeySource" (dict "prefix" (printf "github.apps.%s" $appName) "src" $app "ctx" $) -}}
{{- end -}}
{{- with $app.rotation -}}
{{- if not $hasPool -}}
{{- fail (printf "github.apps.%s: rotation has no effect without instances, and the server rejects it on a single-App config" $appName) -}}
{{- end -}}
{{- with .strategy -}}
{{- if not (has . (list "round_robin" "rate_limit_aware")) -}}
{{- fail (printf "github.apps.%s: rotation.strategy must be round_robin or rate_limit_aware (got %q)" $appName .) -}}
{{- end -}}
{{- end -}}
{{- with .minRemainingPct -}}
{{- if or (lt (float64 .) 0.0) (ge (float64 .) 100.0) -}}
{{- fail (printf "github.apps.%s: rotation.minRemainingPct must be in [0,100) (got %v)" $appName .) -}}
{{- end -}}
{{- end -}}
{{- with .maxAttempts -}}
{{- if lt (int64 .) 1 -}}
{{- fail (printf "github.apps.%s: rotation.maxAttempts must be >= 1 (got %v)" $appName .) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- with $app.policyResolution -}}
{{- if and (not $app.orgPolicyRepo) (has . (list "org_first" "org_only")) -}}
{{- fail (printf "github.apps.%s: policyResolution %q requires orgPolicyRepo — both modes read the organization policy repository" $appName .) -}}
{{- end -}}
{{- if not (has . (list "org_first" "repo_first" "org_only")) -}}
{{- fail (printf "github.apps.%s: policyResolution must be one of org_first, repo_first, org_only (got %q)" $appName .) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- include "github-sts.validateOneKeySourceKind" . -}}
{{- end }}

{{/*
Exactly one key source per app entry or pool instance: a Secret holding the PEM,
or a signer naming a key in a vault. `secretPrivateKeyKey` counts as the Secret
side, because next to a signer it would name a key that is never mounted.
Usage: {{ include "github-sts.validateKeySource" (dict "prefix" "github.apps.x" "src" $app "ctx" $) }}
*/}}
{{- define "github-sts.validateKeySource" -}}
{{- $src := .src -}}
{{- $hasSigner := include "github-sts.hasSigner" $src -}}
{{- if and $hasSigner (or $src.existingSecret $src.secretPrivateKeyKey) -}}
{{- fail (printf "%s: existingSecret/secretPrivateKeyKey and signer are mutually exclusive — the key is either mounted from a Secret or held in a vault" .prefix) -}}
{{- end -}}
{{- if not (or $hasSigner $src.existingSecret) -}}
{{- fail (printf "%s: existingSecret is required, or signer for a key held in a vault — the chart never creates the Secret holding a private key" .prefix) -}}
{{- end -}}
{{- if $hasSigner -}}
{{- $s := $src.signer -}}
{{- if not $s.cloudIdentity -}}
{{- fail (printf "%s: signer.cloudIdentity is required: the name of the cloudIdentities entry that signs with this key" .prefix) -}}
{{- end -}}
{{- if not $s.keyId -}}
{{- fail (printf "%s: signer.keyId is required" .prefix) -}}
{{- end -}}
{{- $identities := .ctx.Values.cloudIdentities | default dict -}}
{{- if not (hasKey $identities (toString $s.cloudIdentity)) -}}
{{- if $identities -}}
{{- fail (printf "%s: signer.cloudIdentity %q is not defined in cloudIdentities (defined: %s)" .prefix (toString $s.cloudIdentity) (keys $identities | sortAlpha | join ", ")) -}}
{{- else -}}
{{- fail (printf "%s: signer.cloudIdentity %q is not defined: cloudIdentities is empty" .prefix (toString $s.cloudIdentity)) -}}
{{- end -}}
{{- end -}}
{{- /* The identity's cloud says what a key identifier looks like. One with
both clouds or neither has no answer: validateCloudIdentities reports it. */ -}}
{{- $identity := get $identities (toString $s.cloudIdentity) | default dict -}}
{{- /* The server's own parse of a Key Vault key identifier: https, a host,
no credentials, query or fragment, and /keys/<name>[/<version>]. */ -}}
{{- if and $identity.azure (not $identity.vault) (not (regexMatch "^https://[^/?#@\\s]+/keys/[0-9A-Za-z-]{1,127}(/[0-9A-Za-z]{1,64})?/?$" $s.keyId)) -}}
{{- fail (printf "%s: signer.keyId must be a Key Vault key URL, https://<vault>.vault.azure.net/keys/<name>[/<version>] (got %q)" .prefix $s.keyId) -}}
{{- end -}}
{{- /* The server's own parse of a Transit key's path: the mount, then the
name after the last /keys/. A bare name, the key's sign path and an Azure key
URL all fail here. */ -}}
{{- if and $identity.vault (not $identity.azure) (not (regexMatch "^[0-9A-Za-z_-][0-9A-Za-z_.-]*(/[0-9A-Za-z_-][0-9A-Za-z_.-]*)*/keys/[0-9A-Za-z_-][0-9A-Za-z_.-]{0,127}$" $s.keyId)) -}}
{{- fail (printf "%s: signer.keyId must be the path of a Transit key, <mount>/keys/<name> (got %q)" .prefix $s.keyId) -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
A broker signs every App JWT in a vault or holds a PEM for every App instance,
never a mix, and nothing falls back from one to the other. The server refuses a
mix at startup; failing here keeps it out of a running release. The first
offender of each kind is named, in app name order.
*/}}
{{- define "github-sts.validateOneKeySourceKind" -}}
{{- $signer := "" -}}
{{- $pem := "" -}}
{{- range $appName, $app := .Values.github.apps -}}
{{- range include "github-sts.appInstances" (dict "name" $appName "app" $app) | fromYamlArray -}}
{{- $where := printf "github.apps.%s instance %s" $appName .name -}}
{{- if and .signer (not $signer) -}}
{{- $signer = $where -}}
{{- else if and (not .signer) (not $pem) -}}
{{- $pem = $where -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and $signer $pem -}}
{{- fail (printf "every app instance must use signer, or every one existingSecret, never a mix: %s uses signer, %s uses existingSecret" $signer $pem) -}}
{{- end -}}
{{- end }}

{{/*
Fail fast on cloud identities github-sts would refuse at startup: an entry
with both clouds or neither, a missing or malformed field, or an entry no
signer names. Each mirrors the server's own check (ADR github-sts/0020,
github-sts/0023).
*/}}
{{- define "github-sts.validateCloudIdentities" -}}
{{- $guid := "^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$" -}}
{{- $used := dict -}}
{{- range include "github-sts.signers" . | fromYamlArray -}}
{{- $_ := set $used (toString .cloudIdentity) true -}}
{{- end -}}
{{- range $name, $identity := .Values.cloudIdentities | default dict -}}
{{- $prefix := printf "cloudIdentities.%s" $name -}}
{{- /* The server's own name rule (validateName), with its messages. */ -}}
{{- if gt (len $name) 100 -}}
{{- fail (printf "%s: name exceeds maximum length of 100" $prefix) -}}
{{- end -}}
{{- if not (regexMatch "^[a-zA-Z0-9._/-]+$" $name) -}}
{{- fail (printf "%s: name contains invalid characters" $prefix) -}}
{{- end -}}
{{- $az := ($identity | default dict).azure -}}
{{- $vault := ($identity | default dict).vault -}}
{{- if and $az $vault -}}
{{- fail (printf "%s: azure and vault are mutually exclusive: define one identity for each" $prefix) -}}
{{- end -}}
{{- if not (or $az $vault) -}}
{{- fail (printf "%s: one of azure or vault is required, the clouds github-sts signs in" $prefix) -}}
{{- end -}}
{{- if $vault -}}
{{- include "github-sts.validateVaultIdentity" (dict "prefix" $prefix "name" $name "vault" $vault) -}}
{{- else -}}
{{- /* The server's own check: both IDs are GUIDs, in any case. An
identity's name (id-github-sts) or a tenant's domain copied by mistake fails
here rather than at the first signature. The principal's object ID is a GUID
too, so only the token exchange catches that one. */ -}}
{{- if not (regexMatch $guid (toString ($az.clientId | default ""))) -}}
{{- fail (printf "%s: azure.clientId must be the client ID of a user-assigned managed identity, a GUID (got %q)" $prefix (toString ($az.clientId | default ""))) -}}
{{- end -}}
{{- if not (regexMatch $guid (toString ($az.tenantId | default ""))) -}}
{{- fail (printf "%s: azure.tenantId must be a Microsoft Entra tenant ID, a GUID (got %q)" $prefix (toString ($az.tenantId | default ""))) -}}
{{- end -}}
{{- end -}}
{{- if not (hasKey $used $name) -}}
{{- fail (printf "%s: no signer names this identity: remove it, or set signer.cloudIdentity on the keys that sign as it" $prefix) -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
The fields of one Vault identity. `audience` is the chart's own: the server
only reads the token the chart projects for it. The name rule is the chart's
too, because the name is the directory that token lands in.
Usage: {{ include "github-sts.validateVaultIdentity" (dict "prefix" "cloudIdentities.x" "name" "x" "vault" $vault) }}
*/}}
{{- define "github-sts.validateVaultIdentity" -}}
{{- $v := .vault -}}
{{- $prefix := .prefix -}}
{{- if not (regexMatch "^[0-9A-Za-z_-][0-9A-Za-z_.-]*$" .name) -}}
{{- fail (printf "%s: the name of a vault identity is a directory in the pod: use letters, digits, '_', '-' and '.', with no '/' and no leading '.'" $prefix) -}}
{{- end -}}
{{- range $field := list "address" "authMount" "role" "audience" -}}
{{- if not (get $v $field | toString | trim) -}}
{{- fail (printf "%s: vault.%s is required" $prefix $field) -}}
{{- end -}}
{{- end -}}
{{- if not (regexMatch "^https://([0-9A-Za-z._-]+|\\[[0-9A-Fa-f:.]+\\])(:[0-9]{1,5})?/?$" $v.address) -}}
{{- fail (printf "%s: vault.address must be Vault's https URL, a host and an optional port with no path (got %q)" $prefix $v.address) -}}
{{- end -}}
{{- if not (regexMatch "^[0-9A-Za-z_-][0-9A-Za-z_.-]*(/[0-9A-Za-z_-][0-9A-Za-z_.-]*)*$" $v.authMount) -}}
{{- fail (printf "%s: vault.authMount must be the path the Kubernetes auth method is mounted at, with no leading or trailing '/' (got %q)" $prefix $v.authMount) -}}
{{- end -}}
{{- if not (regexMatch "^[0-9A-Za-z_-][0-9A-Za-z_.-]{0,127}$" $v.role) -}}
{{- fail (printf "%s: vault.role must be the name of a Kubernetes auth role (got %q)" $prefix $v.role) -}}
{{- end -}}
{{- end }}

{{/*
The first github-sts release that knows `cloud_identities.<name>.vault`.
*/}}
{{- define "github-sts.vaultMinVersion" -}}
0.2.0
{{- end }}

{{/*
A signer needs a github-sts image that knows `signer` and `cloud_identities`,
0.1.3 or later: an older one rejects the key at startup, and the pod
CrashLoopBackOffs. The chart refuses that render when the image is its own
default, `appVersion`. An explicit `image.tag` or `image.digest` is the
operator's choice of image, as for pooled apps, and is not second-guessed.
Once `appVersion` is 0.1.3 or later this check never fires. A Vault identity
needs a later image still, `github-sts.vaultMinVersion`, under the same rules.
*/}}
{{- define "github-sts.validateSignerImage" -}}
{{- if and (include "github-sts.signers" . | fromYamlArray) (not .Values.image.tag) (not .Values.image.digest) (semverCompare "<0.1.3-0" .Chart.AppVersion) -}}
{{- fail (printf "a signer needs a github-sts image that knows signer and cloud_identities, 0.1.3 or later, but this chart's appVersion is %s: set image.tag or image.digest to such an image" .Chart.AppVersion) -}}
{{- end -}}
{{- $min := include "github-sts.vaultMinVersion" . -}}
{{- if and (include "github-sts.vaultIdentities" . | fromYamlArray) (not .Values.image.tag) (not .Values.image.digest) (semverCompare (printf "<%s-0" $min) .Chart.AppVersion) -}}
{{- fail (printf "a vault identity needs a github-sts image that knows cloud_identities.<name>.vault, %s or later, but this chart's appVersion is %s: set image.tag or image.digest to such an image" $min .Chart.AppVersion) -}}
{{- end -}}
{{- end }}

{{/*
Fail fast on declared GitHub issuers github-sts would refuse at startup: an
issuer that is not a GitHub.com enterprise issuer, a duplicate, an issuer
missing from allowedIssuers, or an empty, duplicate or unknown App. Each
mirrors the server's own check (ADR github-sts/0016), in its order.
*/}}
{{- define "github-sts.validateGitHubIssuers" -}}
{{- $seen := dict -}}
{{- range $i, $declared := .Values.oidc.githubIssuers | default list -}}
{{- $prefix := printf "oidc.githubIssuers[%d]" $i -}}
{{- $issuer := toString ($declared.issuer | default "") -}}
{{- /* The server's githubEnterpriseIssuerPattern: the default issuer
followed by one enterprise slug. */ -}}
{{- if not (regexMatch "^https://token\\.actions\\.githubusercontent\\.com/[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$" $issuer) -}}
{{- fail (printf "%s.issuer must be https://token.actions.githubusercontent.com/<enterprise-slug> (got %q)" $prefix $issuer) -}}
{{- end -}}
{{- if hasKey $seen $issuer -}}
{{- fail (printf "%s.issuer duplicates an earlier issuer (got %q)" $prefix $issuer) -}}
{{- end -}}
{{- $_ := set $seen $issuer true -}}
{{- if not (has $issuer ($.Values.oidc.allowedIssuers | default list)) -}}
{{- fail (printf "%s.issuer must also be listed in oidc.allowedIssuers (got %q)" $prefix $issuer) -}}
{{- end -}}
{{- if not $declared.apps -}}
{{- fail (printf "%s.apps must list at least one app" $prefix) -}}
{{- end -}}
{{- $apps := dict -}}
{{- range $declared.apps -}}
{{- $app := toString . -}}
{{- if not $app -}}
{{- fail (printf "%s.apps must not contain empty app names" $prefix) -}}
{{- end -}}
{{- if hasKey $apps $app -}}
{{- fail (printf "%s.apps contains duplicate app %q" $prefix $app) -}}
{{- end -}}
{{- $_ := set $apps $app true -}}
{{- if not (hasKey ($.Values.github.apps | default dict) $app) -}}
{{- fail (printf "%s.apps references unknown app %q: it must be a key of github.apps" $prefix $app) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
A declared GitHub issuer needs a github-sts image that knows
`oidc.github_issuers`, 0.1.3 or later: an older one rejects the key at
startup, and the pod CrashLoopBackOffs. As for a signer, the chart refuses
that render on its default image only, and never once `appVersion` is 0.1.3
or later.
*/}}
{{- define "github-sts.validateGitHubIssuersImage" -}}
{{- if and .Values.oidc.githubIssuers (not .Values.image.tag) (not .Values.image.digest) (semverCompare "<0.1.3-0" .Chart.AppVersion) -}}
{{- fail (printf "oidc.githubIssuers needs a github-sts image that knows oidc.github_issuers, 0.1.3 or later, but this chart's appVersion is %s: set image.tag or image.digest to such an image" .Chart.AppVersion) -}}
{{- end -}}
{{- end }}

{{/* Secret-backed bearer token for an endpoint test hook. */}}
{{- define "github-sts.testEnv" -}}
env:
  - name: STS_TEST_TOKEN
    valueFrom:
      secretKeyRef:
        name: {{ include "github-sts.endpointAuthSecretName" .ctx }}
        key: {{ .key }}
        optional: true
{{- end }}

{{/*
Normalize tracing.endpoint into the bare `host:port` the OTLP exporter expects.

The server hands this value to otlptracegrpc/otlptracehttp `WithEndpoint`,
which takes an address and not a URL, so a scheme is accepted by the server's
own config validation and then fails when the first batch is exported —
visible only in the pod log, with an empty trace backend as the symptom. Reject
it here instead, where the operator is still looking at the terminal.

A missing port gets the protocol default (4317 grpc, 4318 http). An IPv6
address must carry its own brackets, e.g. `[::1]:4317`.
*/}}
{{- define "github-sts.tracingEndpoint" -}}
{{- $t := .Values.tracing -}}
{{- $ep := $t.endpoint | default "" | toString | trim -}}
{{- if contains "://" $ep -}}
{{- fail (printf "tracing.endpoint must be host:port with no scheme (got %q) — the OTLP exporter takes an address, not a URL; choose plaintext or TLS with tracing.insecure" $ep) -}}
{{- end -}}
{{- if regexMatch ":[0-9]+$" $ep -}}
{{- $ep -}}
{{- else -}}
{{- printf "%s:%s" $ep (ternary "4318" "4317" (hasPrefix "http" ($t.protocol | default "grpc" | toString | lower))) -}}
{{- end -}}
{{- end }}

{{/*
Fail fast on tracing values the server would reject at startup, plus the two it
would accept and then quietly do nothing useful with. These mirror the server's
own validation so a bad value stops `helm upgrade` rather than becoming a
CrashLoopBackOff or a trace backend that stays empty.

Only the name -> key direction of headersSecret is checked: `key` carries a
default, so a missing `name` alongside it is the normal disabled state, not a
mistake.
*/}}
{{- define "github-sts.validateTracing" -}}
{{- $t := .Values.tracing -}}
{{- if $t.enabled -}}
{{- if not ($t.endpoint | default "" | toString | trim) -}}
{{- fail "tracing.enabled requires tracing.endpoint — the collector address as host:port (localhost:4317 for a sidecar collector)" -}}
{{- end -}}
{{- if not (has ($t.protocol | default "grpc" | toString | lower) (list "grpc" "http" "http/protobuf")) -}}
{{- fail (printf "tracing.protocol must be grpc or http (got %q)" ($t.protocol | toString)) -}}
{{- end -}}
{{- if kindIs "invalid" $t.sampleRatio -}}
{{- fail "tracing.sampleRatio must be a number between 0 and 1" -}}
{{- end -}}
{{- if or (lt (float64 $t.sampleRatio) 0.0) (gt (float64 $t.sampleRatio) 1.0) -}}
{{- fail (printf "tracing.sampleRatio must be between 0 and 1 (got %v)" $t.sampleRatio) -}}
{{- end -}}
{{- if not ($t.timeout | default "" | toString | trim) -}}
{{- fail "tracing.timeout must be a positive Go duration string (e.g. \"10s\") when tracing is enabled" -}}
{{- end -}}
{{- $_ := include "github-sts.tracingEndpoint" . -}}
{{- end -}}
{{- $hs := $t.headersSecret | default dict -}}
{{- if and $hs.name (not $hs.key) -}}
{{- fail "tracing.headersSecret.name is set but tracing.headersSecret.key is empty — name the key holding the OTLP header string" -}}
{{- end -}}
{{- end }}

{{/*
forceCountedInterval must be a quoted duration string. An unquoted `0` is a
number, which the configmap's `with` would drop, silently leaving the server's
5m instead of "every probe counted"; any other bare number renders without a
unit and the server refuses to start on it.
*/}}
{{- define "github-sts.validateMetrics" -}}
{{- $fc := .Values.metrics.rateLimitPoll.forceCountedInterval -}}
{{- if and (not (kindIs "invalid" $fc)) (not (kindIs "string" $fc)) -}}
{{- fail (printf "metrics.rateLimitPoll.forceCountedInterval must be a quoted Go duration string such as \"5m\" or \"0s\" (got %v)" $fc) -}}
{{- end -}}
{{- end }}
