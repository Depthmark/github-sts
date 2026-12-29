# github-sts

A Kubernetes Helm chart for deploying [github-sts](https://github.com/Depthmark/github-sts) — a Python-based Security Token Service (STS) for the GitHub API.

Workloads with OIDC tokens (GitHub Actions, Azure, Google Cloud, etc.) exchange them for short-lived, scoped GitHub installation tokens. No PATs required. Supports multiple GitHub Apps with YAML-based configuration (ideal for Kubernetes ConfigMaps).

**Homepage:** <https://github.com/Depthmark/github-sts>

## Source Code

* <https://github.com/Depthmark/github-sts>

## Prerequisites

- Kubernetes 1.19+
- Helm 3.0+
- At least one [GitHub App](https://docs.github.com/en/apps) registered with the required permissions
- A Kubernetes Secret containing the GitHub App private key, or the key imported into Azure Key Vault or Vault Transit (see [App keys in Azure Key Vault](#app-keys-in-azure-key-vault) and [App keys in Vault Transit](#app-keys-in-vault-transit))

## Installation

### From OCI Registry (recommended)

```bash
# Create a secret with your GitHub App private key
kubectl create secret generic my-github-app-credentials \
  --from-file=github-app-private-key=/path/to/private_key.pem

# Install the chart
helm install github-sts oci://ghcr.io/depthmark/charts/github-sts \
  --set github.apps.default.appId="YOUR_GITHUB_APP_ID" \
  --set github.apps.default.existingSecret="my-github-app-credentials"
```

### From Source

```bash
git clone https://github.com/Depthmark/github-sts.git
cd github-sts

kubectl create secret generic my-github-app-credentials \
  --from-file=github-app-private-key=/path/to/private_key.pem

helm install github-sts deploy/helm/github-sts \
  --set github.apps.default.appId="YOUR_GITHUB_APP_ID" \
  --set github.apps.default.existingSecret="my-github-app-credentials"
```

### Multiple GitHub Apps

```bash
kubectl create secret generic app1-credentials \
  --from-file=github-app-private-key=/path/to/app1_key.pem
kubectl create secret generic app2-credentials \
  --from-file=github-app-private-key=/path/to/app2_key.pem

helm install github-sts oci://ghcr.io/depthmark/charts/github-sts \
  --set github.apps.app1.appId="111" \
  --set github.apps.app1.existingSecret="app1-credentials" \
  --set github.apps.app2.appId="222" \
  --set github.apps.app2.existingSecret="app2-credentials"
```

> **Note:** Each app's private key must be stored in an existing Kubernetes Secret.
> The app name is used in trust policy paths: `{policy.basePath}/{appName}/{identity}.sts.yaml`

### App Pools (several GitHub Apps behind one name)

An entry under `github.apps` can be backed by a pool of GitHub Apps instead of one. Each instance has its own primary rate-limit budget, so the exchange ceiling for that app name scales with the pool, and the server fails over to another instance when the one it tried is rate-limited or unreachable. Callers keep sending the single logical name in `app=`.

```yaml
github:
  apps:
    checkout:
      orgPolicyRepo: .github
      instances:
        - name: checkout-1          # optional; defaults to appId
          appId: "111111"
          existingSecret: checkout-1-credentials
        - name: checkout-2
          appId: "222222"
          existingSecret: checkout-2-credentials
      rotation:
        strategy: round_robin       # round_robin (default) | rate_limit_aware
        maxAttempts: 2              # bound failover fan-out per request
```

`instances` and `appId` are mutually exclusive on one entry; the chart fails the render if both are set. Each instance's key is projected under `/etc/github-sts/apps/{app}/{appId}/{key}`, so instances may reuse a key name or share a Secret.

Pool support needs github-sts 0.1.1 or later, which is what this chart's `appVersion` pins. An older image rejects `instances:` outright instead of falling back to the flat form. The config decoder runs with known-fields checking, so the pod CrashLoopBackOffs with `field instances not found in type config.AppConfig`. Only an `image.tag` or `image.digest` override below the `appVersion` reaches that state.

Every instance in a pool must be installed with identical permissions and repository access. The server treats members as interchangeable and does not verify that they are, so a mismatched instance shows up as intermittent `422` responses. Alert on `githubsts_app_pool_exhausted_total`, which increments when every instance in a pool failed one request.

### App keys in Azure Key Vault

`signer` replaces `existingSecret` on an entry or a pool instance. The App private key then stays in Azure Key Vault: github-sts sends the vault a digest and receives the signature of the App JWT, and the chart mounts no key into the pod. Each `signer` names the cloud identity that signs with its key, defined once under `cloudIdentities`:

```yaml
cloudIdentities:
  vault-one:
    azure:
      clientId: 00000000-0000-0000-0000-000000000001
      tenantId: 00000000-0000-0000-0000-000000000003
  vault-two:
    azure:
      clientId: 00000000-0000-0000-0000-000000000002
      tenantId: 00000000-0000-0000-0000-000000000003
github:
  apps:
    checkout:
      appId: "111111"
      signer:
        cloudIdentity: vault-one
        keyId: https://vault-one.vault.azure.net/keys/github-app-checkout
    settings:
      appId: "222222"
      signer:
        cloudIdentity: vault-two
        keyId: https://vault-two.vault.azure.net/keys/github-app-settings
```

Each entry is a user-assigned managed identity; `clientId` and `tenantId` are both required, and the identity signs only in vaults of its own tenant. github-sts authenticates by workload identity only: the chart projects one ServiceAccount token for `api://AzureADTokenExchange` and sets `AZURE_FEDERATED_TOKEN_FILE`, and Microsoft Entra ID exchanges that token for whichever identity a key names. No Azure secret exists and no webhook is needed. Each identity needs:

1. A federated credential with this cluster's service account issuer, the subject `system:serviceaccount:<namespace>:<service account>` and the audience `api://AzureADTokenExchange`. `helm install` prints the subject.
2. The `sign` permission on its own keys and nothing else.

The chart fails the render on a `signer` that names an undefined identity, and on an identity no `signer` names. Separate identities split grants and audit logs per vault, not Apps inside one release: the pod can sign as every identity that trusts its ServiceAccount, so run separate releases to isolate Apps from each other.

A release uses one kind of key source: every instance of every app has a `signer`, or every one has an `existingSecret`. The chart refuses a mix, as the server does at startup. `signer` needs a github-sts image that knows `cloud_identities`, 0.1.3 or later. The chart refuses to render a signer on its default image while its `appVersion` is older; an explicit older `image.tag` or `image.digest` is rejected at startup with `field signer not found in type config.AppConfig`.

### App keys in Vault Transit

A cloud identity with a `vault` block signs with a key in the Transit secrets engine of HashiCorp Vault, on the same terms: no key in the pod, and no Vault token to configure. `keyId` is the key's path:

```yaml
cloudIdentities:
  transit-one:
    vault:
      address: https://vault.stsexample.com:8200
      authMount: kubernetes
      role: github-sts
      audience: vault
github:
  apps:
    checkout:
      appId: "111111"
      signer:
        cloudIdentity: transit-one
        keyId: transit/keys/github-app-checkout
```

The chart projects a ServiceAccount token for each entry's `audience`, and github-sts logs in to Vault's Kubernetes auth method with it. Each entry needs:

1. A Kubernetes auth role that binds the release's ServiceAccount and namespace and expects that `audience`. `helm install` prints both names.
2. A policy that allows `update` on the sign path of its own keys, such as `transit/sign/github-app-checkout`, and nothing else. `helm install` prints the paths.
3. Egress to `address`. With `networkPolicy.cilium`, the chart allows its host and port; a Vault that runs in the same cluster needs a rule in `extraEgress` that names its pods.

For a Vault behind a private certificate authority, mount the CA certificate with `extraVolumes` and `extraVolumeMounts` and set `caCertFile` to its path. A `vault` entry needs github-sts 0.2.0 or later, checked the same way as `signer`: an older image reports `field vault not found in type config.CloudIdentityConfig`. One release can hold `azure` and `vault` entries side by side.

## How It Works

```
  Workload                  github-sts                   GitHub
     │                          │                          │
     │  GET /sts/exchange       │                          │
     │  ?scope=org/repo         │                          │
     │  &app=my-app             │                          │
     │  &identity=ci            │                          │
     │  Authorization: Bearer   │                          │
     │─────────────────────────>│                          │
     │                          │  Validate OIDC sig/exp   │
     │                          │  Load trust policy       │
     │                          │  Evaluate claims         │
     │                          │  Request install token ──>
     │                          │<─────────────────────────│
     │<─────────────────────────│                          │
     │  { token, permissions }  │                          │
```

## Trust Policies

Policies are fetched directly from GitHub repositories at `{basePath}/{appName}/{identity}.sts.yaml`.

Default path: `.github/sts/{appName}/{identity}.sts.yaml`

Example policy (`.github/sts/default/ci.sts.yaml`):

```yaml
issuer: https://token.actions.githubusercontent.com
subject: repo:myorg@123456/myrepo@456789:ref:refs/heads/main
audience: https://sts.example.com
github:
  sources:
    - owner_id: "123456"
      repository_id: "456789"
  target:
    owner_id: "123456"
    repository_id: "456789"
permissions:
  contents: read
  issues: write
```

See the [upstream documentation](https://github.com/Depthmark/github-sts#trust-policies) for full policy schema and examples.

## Enterprise Rego Bundles

Set `bundles` to configure signed OPA/Rego bundles. Bundles are evaluated after the YAML trust policy allows and before GitHub token minting, and a deny wins across all applicable bundles.

`bundleEnforcement` sets the top-level `bundle_enforcement` value the server requires; the chart always renders it, defaulting to `optional`. Set it to `required` where a bundle is a control rather than a convenience: under `optional` an empty `bundles` list silently drops the Rego layer, while `required` refuses to start without one.

```yaml
bundles:
  - name: enterprise-baseline
    apps: []
    ref: oci://ghcr.io/example/github-sts-policy@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    expected_policy_revision: "42"
    poll_interval: 5m
    max_staleness: 10m
    fail_mode: closed
    registry:
      auth:
        mode: basic
        username: robot$github-sts
        password_file: /var/run/secrets/bundle/registry-password
    cosign:
      certificate_identity_regexp: '^https://github\.com/example/github-sts-policy/\.github/workflows/release\.yml@refs/heads/main$'
      certificate_oidc_issuer: https://token.actions.githubusercontent.com
```

Registry auth is separate from cosign verification. For `registry.auth.password_file`, local file bundle refs, or `cosign.public_key_ref`, mount files with `extraVolumes` and `extraVolumeMounts` and point `password_file`, `ref`, or `public_key_ref` at the mounted path.

Required mode constrains the entries further, including digest pinning and the signed revision each entry must declare. See the [upstream configuration reference](https://github.com/Depthmark/github-sts#configuration) for those rules.

## GitHub Actions Usage

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - name: Get scoped GitHub token
        id: sts
        run: |
          OIDC_TOKEN=$(curl -sH "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=github-sts" | jq -r '.value')

          GITHUB_TOKEN=$(curl -sf \
            -H "Authorization: Bearer $OIDC_TOKEN" \
            "${{ vars.STS_URL }}/sts/exchange?scope=${{ github.repository }}&app=default&identity=ci" \
            | jq -r '.token')

          echo "::add-mask::$GITHUB_TOKEN"
          echo "token=$GITHUB_TOKEN" >> $GITHUB_OUTPUT

      - name: Use scoped token
        env:
          GITHUB_TOKEN: ${{ steps.sts.outputs.token }}
        run: gh issue list
```

<!-- values:begin -->
## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| affinity | object | `{}` | Affinity rules |
| audit.bufferSize | int | `1024` | Channel buffer size for async audit writes |
| audit.fileEnabled | bool | `false` | Also write the audit stream to a file, in a 100Mi emptyDir. Any caller can fill it, because nothing rotates the file and refused requests are audited too, and the kubelet then evicts the pod. stdout carries every event at `logging.level` info or debug. |
| audit.filePath | string | `"/var/log/github-sts/audit.json"` | Path to audit log file inside the container |
| autoscaling.behavior | object | `{}` | HPA scaling behavior (autoscaling/v2 `behavior` block). Tune scale-up and scale-down stabilization windows / policies to add backpressure when a webhook flood would otherwise saturate the existing replicas. Empty by default; the example below is a conservative starting point. |
| autoscaling.enabled | bool | `false` | Enable Horizontal Pod Autoscaler |
| autoscaling.maxReplicas | int | `10` | Maximum number of replicas |
| autoscaling.minReplicas | int | `2` | Minimum number of replicas |
| autoscaling.targetCPUUtilizationPercentage | int | `80` | Target CPU utilization percentage |
| bundleEnforcement | string | `"optional"` | Bundle enforcement mode: `optional` or `required`. The server requires a valid value here and refuses to start without one, so the chart always renders it. `optional` evaluates whatever `bundles` lists and falls back to YAML-only trust-policy authorization when the list is empty. `required` turns the Rego layer into a startup precondition: at least one bundle must be configured, every entry needs an `expected_policy_revision` and an `oci://` ref pinned to `@sha256:<64 hex>`, `allow_mutable_ref` and `cosign.skip_verification` must stay false, and a bundle that applies to every app (`apps: []`) must use `fail_mode: closed`. |
| bundles | list | `[]` | Signed Rego/OPA bundles evaluated after the YAML trust policy allows and before a GitHub installation token is minted. Entries are passed through to the server's top-level `bundles:` config without validation or renaming, so use the server's snake_case field names. For a local file ref, `registry.auth.password_file`, or `cosign.public_key_ref`, mount the file with `extraVolumes` and `extraVolumeMounts` and point the field at the mounted path. |
| cloudIdentities | object | `{}` | Cloud identities map, by name. |
| commonLabels | object | `{}` | Labels to add to all deployed objects |
| endpointAuth.existingSecret | string | `""` | Existing Secret holding the tokens. When empty and a token is set below, the chart creates a Secret of its own. Point this at your own Secret when the token comes from an external secret manager. The chart then renders no Secret and only references it, and the two key names below declare which tokens that Secret actually holds. |
| endpointAuth.healthKey | string | `"health-auth-token"` | Key inside the Secret holding the /health bearer token. Clear it to declare that `existingSecret` holds no health token, which leaves /health unauthenticated and lets the liveness probe stay on `httpGet`. |
| endpointAuth.healthToken | string | `""` | Bearer token required on `GET /health`. Empty leaves /health open. `/ready` is never authenticated by the broker, so readiness and startup probes are unaffected. Ignored when `existingSecret` is set. |
| endpointAuth.metricsKey | string | `"metrics-auth-token"` | Key inside the Secret holding the /metrics bearer token. Clear it to declare that `existingSecret` holds no metrics token. The chart then wires no bearer token into the ServiceMonitor or PodMonitor, which would otherwise point Prometheus at a key that does not exist and break the scrape. |
| endpointAuth.metricsToken | string | `""` | Bearer token required on `GET /metrics`. Empty leaves /metrics open. Prometheus needs the same token. See `serviceMonitor.bearerTokenSecret`. Ignored when `existingSecret` is set. |
| extraEnv | list | `[]` | Extra environment variables |
| extraVolumeMounts | list | `[]` | Extra volume mounts for the container |
| extraVolumes | list | `[]` | Extra volumes for the pod |
| fullnameOverride | string | `""` | Override the full release name |
| github.apps | object | `{}` | GitHub Apps map. At least one app must be configured. |
| httproute.annotations | object | `{}` | HTTPRoute annotations |
| httproute.enabled | bool | `false` | Enable HTTPRoute |
| httproute.hostnames | list | `[]` | Hostnames for routing |
| httproute.parentRefs | list | `[]` | Gateway parent references |
| httproute.paths | list | `[{"path":"/sts/","type":"PathPrefix"}]` | Path matches routed to the Service. Scoped the same way as `ingress.hosts`: the default routes the exchange endpoint only and keeps `/health`, `/ready` and `/metrics` off the Gateway. Each entry takes a `path` and a `type` (`PathPrefix` or `Exact`). The list may not be empty — Gateway API reads a rule with no matches as matching every path. |
| httproute.port | int | `8080` | Port to route traffic to |
| image.digest | string | `""` | Image digest in `sha256:<hex>` form. When set, the chart renders `repository@digest` and `tag` is ignored. Pin by digest in production so the deployed bytes are immutable and verifiable by cosign / Kyverno `verifyImages` / Sigstore policy-controller. Tag-based pulls can silently change underneath you when a tag is overwritten upstream; digest pulls cannot. Use `crane digest <image:tag>` (or `docker buildx imagetools inspect`) to resolve a tag to its digest before setting this. |
| image.pullPolicy | string | `"IfNotPresent"` | Image pull policy. With a tag pull, `IfNotPresent` is fine; with a digest pull, the kubelet treats the digest as immutable and skips re-pull regardless of policy. |
| image.registry | string | `"ghcr.io"` | Image registry |
| image.repository | string | `"depthmark/github-sts"` | Image repository |
| image.tag | string | `""` | Image tag (defaults to Chart.appVersion). Ignored when `digest` is set. |
| imagePullSecrets | list | `[]` | Secrets for pulling images from private registries |
| ingress.annotations | object | `{}` | Ingress annotations |
| ingress.className | string | `""` | Ingress class name |
| ingress.enabled | bool | `false` | Enable Ingress |
| ingress.hosts | list | `[{"host":"github-sts.example.com","paths":[{"path":"/sts/","pathType":"Prefix"}]}]` | Ingress host rules. The default publishes the exchange endpoint and nothing else: `/sts/` with `pathType: Prefix` matches `/sts/exchange` and leaves `/health`, `/ready` and `/metrics` reachable only from inside the cluster. Widening a path to `/` puts all three on the public hostname — `/metrics` is unauthenticated unless `endpointAuth.metricsToken` is set, and it carries per-app exchange counts and GitHub API rate limit state. |
| ingress.tls | list | `[]` | TLS configuration |
| jti.backend | string | `"memory"` | Backend: "memory" or "redis". `memory` keeps replay protection per pod, so the chart refuses to render with more than one pod (replicaCount or autoscaling.maxReplicas above 1) unless this is `redis`. |
| jti.redisUrl | string | `""` | Redis connection URL, written to the ConfigMap as is. For a URL with a password, leave this empty and set GITHUBSTS_JTI_REDIS_URL from a Secret in `extraEnv`. One of the two is required if backend=redis |
| jti.ttl | string | `"1h"` | How long to remember consumed JTIs (Go duration string) |
| logging.level | string | `"info"` | Application log level (debug | info | warn | error) |
| logging.suppressHealthLogs | bool | `true` | Suppress health/ready/metrics access logs |
| metrics.authToken | string | `""` | DEPRECATED, removed in a future chart release. Use `endpointAuth.metricsToken`, which keeps the token out of the ConfigMap. Combining it with `endpointAuth.metricsToken` or `endpointAuth.existingSecret` is rejected at render time, because the deprecated value would otherwise be discarded without warning. |
| metrics.enabled | bool | `true` | Enable Prometheus metrics endpoint |
| metrics.rateLimitPoll.enabled | bool | `true` | Probe each pool member's installation rate limit bucket on a timer, with a conditional `GET /emojis` request. Feeds the `githubsts_github_rate_limit_*` gauges and the quota readings that `rotation.strategy: rate_limit_aware` routes on; with this off, those readings come only from github-sts's own GitHub calls. |
| metrics.rateLimitPoll.forceCountedInterval | string | `""` | Longest a probe may answer from a cached `304` before it pays for a counted read again (Go duration string). A `304` carries no usable reading for an installation token, so this bounds how stale the quota view behind `rate_limit_aware` can get, at the cost of one spent request per instance each time it forces a read. `"0s"` makes every probe counted. Empty leaves the key out of the rendered config, so the server's own default (`5m`) applies and an image older than 0.1.2, which rejects the key, still starts. |
| metrics.rateLimitPoll.interval | string | `"60s"` | Probe interval (Go duration string). Only the first probe per token spends a request; later ones are answered with a free `304 Not Modified`. |
| metrics.reachabilityProbe.enabled | bool | `true` | Enable periodic GitHub API reachability probing |
| metrics.reachabilityProbe.interval | string | `"30s"` | Probe interval (Go duration string) |
| nameOverride | string | `""` | Override the chart name |
| networkPolicy.allowKubeDns | bool | `true` | Allow egress to kube-dns (UDP/TCP 53). Applies to whichever policy kinds are enabled. Required for any FQDN/external lookup to resolve. |
| networkPolicy.cilium.deriveJwksHostsFromIssuers | bool | `true` | Append issuer hosts and `oidc.trustedJwksHosts` values to the FQDN allow-list as `matchName` entries — issuer hosts cover the same-host JWKS case (GitHub Actions), trustedJwksHosts cover providers that publish JWKS on a different host (Google → www.googleapis.com). Disable to manage the FQDN list manually via `fqdns`. |
| networkPolicy.cilium.deriveSignerHosts | bool | `true` | Allow egress to every vault a `signer` under `github.apps` signs in. For Azure, that is the host of each `keyId` and `login.microsoftonline.com`, where the pod exchanges its token, on TCP 443. For Vault, it is the host and the port of the identity's `address`; a Vault that runs in this cluster is matched by its pods instead, so name them in `extraEgress`. github-sts refuses to start when a key cannot sign, so a vault it cannot reach stops the rollout. Disable to manage these rules manually via `fqdns` and `extraEgress`. |
| networkPolicy.cilium.enabled | bool | `false` | Render a CiliumNetworkPolicy. |
| networkPolicy.cilium.extraEgress | list | `[]` | Free-form egress rules merged into the policy. |
| networkPolicy.cilium.extraIngress | list | `[]` | Free-form ingress rules merged into the policy. |
| networkPolicy.cilium.fqdns | list | `[]` | FQDNSelector entries allowed for egress on TCP 443. Each entry is a `matchName` or `matchPattern` map. |
| networkPolicy.cilium.fromEndpoints | list | `[]` | EndpointSelector entries allowed to reach the Service port. |
| networkPolicy.native.cidrs | list | `[]` | External CIDR ranges allowed for egress on TCP 443 (e.g. GitHub API, JWKS issuer hosts). Operators must populate this for their environment. |
| networkPolicy.native.enabled | bool | `false` | Render a native NetworkPolicy. Sets policyTypes: [Ingress, Egress]; rules not listed are denied. |
| networkPolicy.native.extraEgress | list | `[]` | Free-form egress rules merged into the policy (NetworkPolicyEgressRule shape). |
| networkPolicy.native.extraIngress | list | `[]` | Free-form ingress rules merged into the policy (NetworkPolicyIngressRule shape). |
| networkPolicy.native.from | list | `[]` | NetworkPolicyPeer entries allowed to reach the Service port. Empty list means no in-cluster ingress is permitted. |
| nodeSelector | object | `{}` | Node selector |
| oidc.allowedIssuers | list | `["https://token.actions.githubusercontent.com"]` | Allowed OIDC token issuers |
| oidc.githubIssuers | list | `[]` | Extra GitHub issuers, each enabled for a bounded list of Apps. A GitHub.com enterprise that set `include_enterprise_slug` signs its tokens with its own issuer, `https://token.actions.githubusercontent.com/<slug>`. Declaring it gives those tokens the same GitHub identity checks as the default issuer, with the immutable subject always required, and denies them with `issuer_not_enabled` for any App not in `apps`. Listed in `allowedIssuers` alone, the same issuer stays a generic issuer with no GitHub identity checks.  Each `issuer` must also appear in `allowedIssuers`, and each of its `apps` must be a key of `github.apps`. The chart refuses to render otherwise, as the server refuses to start. The issuer shares the default issuer's keys on the same host, so it needs no `trustedJwksHosts` entry.  Needs a github-sts image that knows `oidc.github_issuers`, 0.1.3 or later. The chart refuses to render an issuer on its default image while its `appVersion` is older, and omits the key when this list is empty.  Example:   - issuer: https://token.actions.githubusercontent.com/myorg-enterprise     apps: [deploy] |
| oidc.requireImmutableSubjectClaims | bool | `true` | Require GitHub.com Actions tokens to carry immutable owner and repository IDs inside the `sub` claim, in the form `repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH`. This is the broker's own default, so rendering it changes nothing until you set it to false.  It gates only what `sub` must contain. The separate signed `repository_id` and `repository_owner_id` claims are mandatory for every GitHub.com token either way, and the broker cross-checks them against the subject before audience, replay or policy work. It describes the default issuer only: an issuer in `githubIssuers` always requires the immutable subject, whatever this value. Tokens from any other issuer are unaffected, and the immutable format does not exist on GitHub Enterprise Server.  Repositories created before 2026-07-15 keep the name-only subject format until they opt in through the organization or repository Actions OIDC setting, or the REST API. Until a repository has opted in, its exchanges are rejected with `githubsts_oidc_validation_errors_total{reason="github_identity_immutable_subject_required"}`.  Set false only as an explicit, temporary migration posture: the legacy name-only subject is vulnerable to repository namespace reuse, so an attacker who acquires an abandoned owner/repo name can present a subject that matches a trust policy written for the original. The broker logs a startup warning, reports `security.require_immutable_subject_claims: false` on `/health`, and drops the `githubsts_oidc_immutable_subject_claims_required` gauge to 0 so the posture is alertable. |
| oidc.requiredAudience | string | `""` | Server-wide required `aud` claim. When set, every token must carry this value before any policy lookup or JTI reservation runs — defense in depth on top of the per-policy `audience:` field. Leave empty to rely solely on per-policy `audience:` enforcement. Recommended in production: set this to the public URL of your STS deployment so a misconfigured or permissive policy file cannot accept tokens minted for an unrelated relying party. |
| oidc.trustedJwksHosts | object | `{}` | Per-issuer JWKS host overrides. Default behavior pins the JWKS `Host` header to the issuer host (so a malicious DNS answer for the issuer cannot redirect signing-key fetches elsewhere). This map is the escape hatch for issuers that legitimately publish JWKS on a different host — Google's `accounts.google.com` issues tokens but serves JWKS from `www.googleapis.com`, for example. Keys are full issuer URLs (with scheme), values are lists of allowed hostnames.  Verify before pinning:   curl -s https://accounts.google.com/.well-known/openid-configuration \     | jq -r .jwks_uri  When `networkPolicy.cilium.enabled=true`, hosts in this map are auto-appended to the FQDN egress allow-list alongside issuer hosts. Native NetworkPolicy users must add the corresponding CIDRs to `networkPolicy.native.cidrs` manually (no FQDN matching available). |
| pdb.enabled | bool | `true` | Create a PodDisruptionBudget. Recommended whenever replicaCount > 1 or autoscaling is enabled, so a node drain cannot evict every replica at once. |
| pdb.maxUnavailable | string | `nil` | Maximum number of pods that may be unavailable during a voluntary disruption. Set this OR minAvailable, not both. |
| pdb.minAvailable | int | `1` | Minimum number of pods that must remain available during a voluntary disruption. Mutually exclusive with maxUnavailable. Defaults to 1 when neither field is set. |
| podAnnotations | object | `{}` | Additional pod annotations |
| podLabels | object | `{}` | Additional pod labels |
| podMonitor.annotations | object | `{}` | Annotations for the PodMonitor |
| podMonitor.bearerTokenSecret | object | `{}` | Secret holding the bearer token Prometheus presents when scraping. Required once `endpointAuth.metricsToken` is set, or scrapes return 401. Defaults to the chart's endpoint-auth Secret when left empty and a token is configured. When this monitor uses another namespace, mirror the Secret there because the operator resolves it from the monitor namespace. |
| podMonitor.enabled | bool | `false` | Whether to create a PodMonitor |
| podMonitor.honorLabels | bool | `false` | Honor labels |
| podMonitor.interval | string | `"30s"` | Scrape interval |
| podMonitor.labels | object | `{}` | Additional labels for the PodMonitor |
| podMonitor.metricRelabelings | list | `[]` | Metric relabeling configs |
| podMonitor.namespace | string | `""` | Namespace where the PodMonitor should be created (defaults to release namespace) |
| podMonitor.path | string | `"/metrics"` | Path to scrape metrics from |
| podMonitor.relabelings | list | `[]` | Relabeling configs |
| podMonitor.scheme | string | `""` | Scrape scheme. Empty means auto: `https` when `tls.enabled`, else `http`. Set explicitly only when something outside the chart (a mesh sidecar terminating TLS, for example) changes what the scraper sees. |
| podMonitor.scrapeTimeout | string | `"10s"` | Scrape timeout |
| podMonitor.tlsConfig | object | `{}` | `tlsConfig` for the scrape endpoint. When `tls.enabled` is true and this is empty, the chart emits `insecureSkipVerify: true`, because Prometheus connects to a Pod IP that a normal serving certificate has no SAN for. That encrypts the scrape without authenticating the target — supply `ca` / `caFile` plus `serverName` to verify it properly, and `cert` + `keySecret` as well when `tls.clientAuth.enabled` is on, or scrapes will be rejected. |
| podSecurityContext.fsGroup | int | `65534` | Filesystem group |
| podSecurityContext.runAsGroup | int | `65534` | Primary GID for the container process. Pairs with `runAsUser` so the process has no group membership inherited from the image (some images ship with `gid=0` even when `uid` is non-root, which fails Pod Security Admission `restricted` and several CIS benchmarks). Distroless `nonroot` already provides gid 65534, so this is a defense-in-depth assertion rather than a behavior change for the default image. |
| podSecurityContext.runAsNonRoot | bool | `true` | Require non-root user |
| podSecurityContext.runAsUser | int | `65534` | UID to run as |
| podSecurityContext.seccompProfile | object | `{"type":"RuntimeDefault"}` | Seccomp profile applied to all containers in the pod |
| policy.basePath | string | `".github/sts"` | Base path in repos for trust policies |
| policy.cacheTtl | string | `"60s"` | Cache TTL (Go duration string, e.g. "60s", "5m") |
| probes.liveness.enabled | bool | `true` | Enable liveness probe |
| probes.liveness.failureThreshold | int | `3` | Failure threshold for liveness probe |
| probes.liveness.initialDelaySeconds | int | `10` | Initial delay before liveness probe starts |
| probes.liveness.periodSeconds | int | `30` | Period between liveness probes |
| probes.liveness.timeoutSeconds | int | `3` | Timeout for liveness probe |
| probes.mode | string | `"auto"` | Probe transport for the startup / readiness / liveness probes. `auto` (default) picks `httpGet` over HTTP, `httpGet` over HTTPS when `tls.enabled`, and `tcpSocket` when `tls.clientAuth.enabled` — the kubelet cannot present a client certificate, so an HTTP probe against an mTLS listener fails the handshake and would crash-loop the pod. Force a specific transport with `httpGet` or `tcpSocket`; note that `tcpSocket` only proves the listener accepts connections, not that `/ready` returns 200. Also use `tcpSocket` with `endpointAuth.existingSecret`, because the kubelet cannot read that Secret to construct the liveness Authorization header. |
| probes.readiness.enabled | bool | `true` | Enable readiness probe |
| probes.readiness.failureThreshold | int | `3` | Failure threshold for readiness probe |
| probes.readiness.initialDelaySeconds | int | `5` | Initial delay before readiness probe starts |
| probes.readiness.periodSeconds | int | `10` | Period between readiness probes |
| probes.readiness.timeoutSeconds | int | `3` | Timeout for readiness probe |
| probes.startup.enabled | bool | `false` | Enable startup probe. When true, liveness/readiness are gated until this probe first succeeds. |
| probes.startup.failureThreshold | int | `30` | Number of consecutive failures before the kubelet gives up and restarts the container. Maximum startup time = `failureThreshold * periodSeconds` (default 30 * 5s = 150s). |
| probes.startup.initialDelaySeconds | int | `0` | Seconds the kubelet waits after the container starts before the first probe. Usually 0 since `failureThreshold * periodSeconds` already provides the startup budget. |
| probes.startup.periodSeconds | int | `5` | Seconds between probe attempts. Combined with `failureThreshold` it sets the maximum allowed startup time. |
| probes.startup.timeoutSeconds | int | `3` | Per-attempt HTTP timeout. Increase if startup work makes `/ready` respond slowly under contention. |
| rateLimit.burst | int | `20` | Maximum burst size per IP |
| rateLimit.enabled | bool | `false` | Enable per-IP rate limiting |
| rateLimit.exemptCidrs | list | `[]` | CIDR ranges exempt from rate limiting |
| rateLimit.rate | int | `10` | Requests per second per IP |
| replicaCount | int | `1` | Number of replicas. Defaulted to 1 because the default `jti.backend` (memory) keeps replay protection per pod: with more than one pod, a used OIDC token works again on the others. Scale out with `jti.backend: redis`. |
| resources | object | `{}` | Resource requests and limits |
| revisionHistoryLimit | int | `5` | Maximum number of old ReplicaSets retained for `kubectl rollout undo`. Each pod-template change (image bump, ConfigMap checksum change, values tweak) produces a new ReplicaSet; the old ones stay scaled to 0 as history. Higher = deeper rollback window but more etcd objects and `kubectl get rs` noise; lower = leaner cluster state but fewer rollback targets. Set to 0 to disable rollback entirely. The Kubernetes default is 10; 5 is a balance for this chart since `checksum/config` causes a roll on every config change. |
| securityContext.allowPrivilegeEscalation | bool | `false` | Disallow privilege escalation |
| securityContext.capabilities.drop | list | `["ALL"]` | Linux capabilities to drop |
| securityContext.readOnlyRootFilesystem | bool | `true` | Read-only root filesystem |
| securityContext.seccompProfile | object | `{"type":"RuntimeDefault"}` | Seccomp profile for the container (overrides pod-level profile) |
| server.shutdownTimeout | string | `"10s"` | Graceful shutdown timeout (Go duration string) |
| server.trustForwardedHeaders | bool | `false` | Trust X-Forwarded-For headers for client IP (enable when behind a reverse proxy) |
| service.annotations | object | `{}` | Service annotations |
| service.appProtocol | string | `""` | Value for the Service port's `appProtocol` field. Empty means auto: `https` when `tls.enabled`, otherwise the field is omitted. Ingress controllers and mesh implementations use it to decide how to talk to the backend; it is advisory, so a controller that keys off its own annotation (e.g. `nginx.ingress.kubernetes.io/backend-protocol: HTTPS`) still needs that annotation set as well. |
| service.port | int | `8080` | Service port |
| service.targetPort | int | `8080` | Container target port |
| service.type | string | `"ClusterIP"` | Service type |
| serviceAccount.annotations | object | `{}` | Annotations to add to the service account |
| serviceAccount.automountServiceAccountToken | bool | `false` | Whether to automount the service account token |
| serviceAccount.create | bool | `true` | Whether to create a service account |
| serviceAccount.name | string | `""` | Name of the service account (defaults to fullname) |
| serviceMonitor.annotations | object | `{}` | Annotations for the ServiceMonitor |
| serviceMonitor.bearerTokenSecret | object | `{}` | Secret holding the bearer token Prometheus presents when scraping. Required once `endpointAuth.metricsToken` is set, or scrapes return 401. Defaults to the chart's endpoint-auth Secret when left empty and a token is configured. When this monitor uses another namespace, mirror the Secret there because the operator resolves it from the monitor namespace. |
| serviceMonitor.enabled | bool | `false` | Whether to create a ServiceMonitor |
| serviceMonitor.honorLabels | bool | `false` | Honor labels |
| serviceMonitor.interval | string | `"30s"` | Scrape interval |
| serviceMonitor.labels | object | `{}` | Additional labels for the ServiceMonitor |
| serviceMonitor.metricRelabelings | list | `[]` | Metric relabeling configs |
| serviceMonitor.namespace | string | `""` | Namespace where the ServiceMonitor should be created (defaults to release namespace) |
| serviceMonitor.path | string | `"/metrics"` | Path to scrape metrics from |
| serviceMonitor.relabelings | list | `[]` | Relabeling configs |
| serviceMonitor.scheme | string | `""` | Scrape scheme. Empty means auto: `https` when `tls.enabled`, else `http`. Set explicitly only when something outside the chart (a mesh sidecar terminating TLS, for example) changes what the scraper sees. |
| serviceMonitor.scrapeTimeout | string | `"10s"` | Scrape timeout |
| serviceMonitor.tlsConfig | object | `{}` | `tlsConfig` for the scrape endpoint. When `tls.enabled` is true and this is empty, the chart emits `insecureSkipVerify: true`, because Prometheus connects to a Pod IP that a normal serving certificate has no SAN for. That encrypts the scrape without authenticating the target — supply `ca` / `caFile` plus `serverName` to verify it properly, and `cert` + `keySecret` as well when `tls.clientAuth.enabled` is on, or scrapes will be rejected. |
| terminationGracePeriodSeconds | int | `30` | Pod terminationGracePeriodSeconds. Time the kubelet waits between SIGTERM and SIGKILL during pod shutdown. Must comfortably exceed `server.shutdownTimeout` (default 10s) plus probe drain time so in-flight `/sts/exchange` requests can complete before the container is killed. Setting this too low drops connections during rolling updates and node drains; setting it very high slows down voluntary disruptions but does not affect normal pod startup. |
| tests.enabled | bool | `true` | Render the `helm test` hook pods. Automatically skipped when `tls.clientAuth.enabled` is true, since the probe pods have no client certificate to present and every request would be rejected at the handshake. |
| tests.image | string | `"busybox:1.37"` | Image the test pods run. The test script uses `curl` when the image provides it and falls back to `wget`, so a curl image can be dropped in as is. Override the default when `tls.minVersion` is `"1.3"`: BusyBox's built-in TLS stack only speaks TLS 1.2 and the handshake would fail. |
| tls.certKey | string | `"tls.crt"` | Key inside `existingSecret` holding the PEM certificate chain. |
| tls.cipherSuites | list | `[]` | TLS 1.2 cipher suite allow-list, as IANA names (e.g. `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`). Empty means the Go defaults: ECDHE key exchange throughout, AES-GCM and ChaCha20-Poly1305 preferred, but AES-CBC with a SHA-1 MAC still accepted. Pin the list when that last part is not acceptable. Must be empty when `minVersion` is `"1.3"`, where suites are not configurable and the application rejects the combination at startup. |
| tls.clientAuth.caKey | string | `"ca.crt"` | Key inside the CA Secret holding the PEM CA bundle. |
| tls.clientAuth.enabled | bool | `false` | Require every client to present a certificate signed by the CA bundle in `clientAuth.caKey`. Verification is enforced for the whole listener — `/health`, `/ready` and `/metrics` included — so the chart switches the kubelet probes to `tcpSocket` (the kubelet cannot present a client certificate) and skips the `helm test` hooks. Prometheus needs client credentials in `serviceMonitor.tlsConfig` / `podMonitor.tlsConfig` to keep scraping. |
| tls.clientAuth.existingSecret | string | `""` | Existing Secret holding the trusted client CA bundle. Defaults to `tls.existingSecret`, which is convenient when cert-manager writes `ca.crt` alongside the serving cert. Point it at a separate Secret when the client CA is a different trust root than the serving CA. |
| tls.enabled | bool | `false` | Serve HTTPS directly from the pod. Switches the container port name to `https`, points the probes at the HTTPS scheme, and makes the chart mount `existingSecret` into the pod. Terminating at the ingress/Gateway remains the simpler model; reach for this only when the extra hop matters. |
| tls.existingSecret | string | `""` | Existing Secret holding the server certificate and private key. Required when `tls.enabled` is true. A standard `kubernetes.io/tls` Secret works as is (cert-manager, an internal PKI, or `kubectl create secret tls`); an Opaque Secret works too as long as `certKey` / `keyKey` name its keys. The chart never generates certificates — a self-signed cert is a local-testing tool, not a deployment target. |
| tls.keyKey | string | `"tls.key"` | Key inside `existingSecret` holding the PEM private key. |
| tls.minVersion | string | `"1.2"` | Minimum accepted TLS version: `"1.2"` or `"1.3"`. Raise to `"1.3"` when every client supports it: the suites stop being configurable and the TLS 1.2 negotiation surface goes away, at the cost of rejecting older clients outright. |
| tls.mountPath | string | `"/etc/github-sts-tls"` | Directory the certificate material is mounted at. A directory of its own by default, which keeps it out of `/etc/github-sts`, where the config ConfigMap and the per-app key mounts already live. Any path the container does not already use works. |
| tls.reloadInterval | string | `""` | Certificate hot-reload poll interval (Go duration string, e.g. `"1h"`). Empty or `"0"` disables it. Kubernetes updates a mounted Secret in place on renewal, so without polling a cert-manager rotation only takes effect at the next pod restart. Set this to something well under the renewal window (cert-manager renews at 2/3 of lifetime by default) for rotation without a rollout. |
| tolerations | list | `[]` | Tolerations |
| topologySpreadConstraints | list | `[]` | Topology spread constraints |
| tracing.enabled | bool | `false` | Export OTLP traces to `tracing.endpoint`. When false the server installs a no-op tracer, so instrumentation costs effectively nothing. |
| tracing.endpoint | string | `""` | Collector address as bare `host:port` — no scheme. The server passes this to the OTLP exporter's `WithEndpoint`, which does not parse URLs, so `http://collector:4317` fails at export time rather than at startup; the chart rejects it during rendering instead. The protocol default port (4317 for grpc, 4318 for http) is appended when you omit one. Use `localhost:4317` for a collector running as a sidecar. Required when `tracing.enabled` is true. An IPv6 literal must carry its own brackets and port, e.g. `[::1]:4317`. |
| tracing.environment | string | `""` | `deployment.environment` resource attribute (e.g. `staging`, `prod`). Omitted from the config when empty. |
| tracing.headersSecret.key | string | `"otlp-headers"` | Key inside `headersSecret.name`. The value uses OTLP header syntax: comma-separated `key=value` pairs, e.g. `api-key=abc,x-tenant=acme`. |
| tracing.headersSecret.name | string | `""` | Existing Secret holding the header string. Empty disables the environment variable entirely. |
| tracing.insecure | bool | `true` | Export over plaintext. Defaults to true because the deployment this is built for is a hop to an in-cluster collector on the pod network, where there is no certificate to verify and TLS would only fail the handshake. Set to false when exporting straight to a vendor endpoint over the internet, and pair it with `tracing.headersSecret` for the API key. |
| tracing.protocol | string | `"grpc"` | OTLP transport: `grpc` (default) or `http`. |
| tracing.sampleRatio | float | `1` | Head sampling ratio between 0 and 1, applied `ParentBased` so an inbound sampling decision is respected. Keep this at 1.0 and tail-sample in the Collector instead: the exchange result is not known when a head sampler runs, so sampling down here throws away denials and failovers at random — exactly the traces worth keeping for a security broker. |
| tracing.serviceName | string | `""` | `service.name` resource attribute. Empty uses the server's own default, `github-sts`. Override it when two releases export to the same tracing backend and need to be told apart; leaving it alone keeps the value that shipped dashboards and alerts key on. |
| tracing.timeout | string | `"10s"` | Per-export timeout (Go duration string). Note that this always wins over `OTEL_EXPORTER_OTLP_TIMEOUT`, which the server never consults. |
<!-- values:end -->

## Ingress & Routing

### Ingress (Traditional)

```bash
helm install github-sts oci://ghcr.io/depthmark/charts/github-sts \
  --set github.apps.default.appId="YOUR_APP_ID" \
  --set github.apps.default.existingSecret="my-github-app-credentials" \
  --set ingress.enabled=true \
  --set ingress.className="nginx" \
  --set ingress.hosts[0].host="github-sts.example.com"
```

### HTTPRoute (Gateway API)

Requires Gateway API CRDs. HTTPRoute is more powerful and flexible than Ingress.

```bash
helm install github-sts oci://ghcr.io/depthmark/charts/github-sts \
  --set github.apps.default.appId="YOUR_APP_ID" \
  --set github.apps.default.existingSecret="my-github-app-credentials" \
  --set httproute.enabled=true \
  --set httproute.parentRefs[0].name="my-gateway" \
  --set httproute.hostnames[0]="github-sts.example.com"
```

### Published paths

Both routes default to the exchange endpoint alone — `/sts/` as a prefix match —
and neither publishes `/health`, `/ready`, or `/metrics`. The container serves
all four on one port, so the route is what decides which of them are reachable
from outside the cluster. Widening `ingress.hosts[].paths` or `httproute.paths`
to `/` puts the unauthenticated `/metrics` endpoint, and its per-app exchange
counts and rate limit state, on the public hostname.

## TLS & mTLS

The pod serves plain HTTP by default and TLS terminates in front of it, at the
ingress controller (`ingress.tls`) or the Gateway. Enable the `tls` block when
the hop between the proxy and the pod must be encrypted as well, when nothing
fronts the Service, or when clients must present a certificate.

```bash
kubectl create secret tls github-sts-tls --cert=tls.crt --key=tls.key

helm upgrade --install github-sts oci://ghcr.io/depthmark/charts/github-sts \
  --set github.apps.default.appId="YOUR_APP_ID" \
  --set github.apps.default.existingSecret="my-github-app-credentials" \
  --set tls.enabled=true \
  --set tls.existingSecret=github-sts-tls \
  --set tls.reloadInterval=1h
```

The chart then mounts the certificate at `tls.mountPath`, renames the container
and Service port to `https`, and points the probes, the monitors, and the test
hooks at HTTPS. It does not reconfigure the proxy in front: that still needs its
own backend-protocol setting, such as
`nginx.ingress.kubernetes.io/backend-protocol: HTTPS` or a Gateway API
`BackendTLSPolicy`.

Adding `tls.clientAuth.enabled=true` requires and verifies a client certificate
on every endpoint, `/health`, `/ready`, and `/metrics` included. The probes fall
back to `tcpSocket` because the kubelet cannot present one, the `helm test`
hooks stop rendering for the same reason, and Prometheus needs client
credentials in `serviceMonitor.tlsConfig` or `podMonitor.tlsConfig`.

Requires a server image that supports the `server.tls` configuration section.
Full guidance, including certificate rotation, cipher suites, and verification
steps, is in [the TLS and mTLS guide](https://depthmark.github.io/github-sts/integrations/helm-chart/tls/).

## Testing

After deploying the chart, you can run the built-in Helm tests:

```bash
helm test github-sts
```

The tests validate:
- `/health` endpoint returns HTTP 200 with `{"status":"ok"}`
- `/ready` endpoint returns HTTP 200
- `/metrics` endpoint returns Prometheus metrics (when `metrics.enabled=true`)

They follow `tls.enabled` automatically (HTTPS without certificate verification)
and are skipped entirely under `tls.clientAuth.enabled`, since the hook pods have
no client certificate to present. The hook script prefers `curl` and falls back to
`wget`, so `tests.image` can be pointed at a curl image — required with
`tls.minVersion: "1.3"`, which BusyBox's TLS stack cannot negotiate.

## Upgrade

```bash
helm upgrade github-sts oci://ghcr.io/depthmark/charts/github-sts \
  --set github.apps.default.appId="YOUR_APP_ID" \
  --set github.apps.default.existingSecret="my-github-app-credentials"
```

## Uninstall

```bash
helm uninstall github-sts
```

## Features

- Multi-replica deployment support
- Health checks (readiness & liveness probes)
- Horizontal pod autoscaling
- Ingress support (traditional Kubernetes API)
- HTTPRoute support (Gateway API)
- Native TLS and mutual TLS termination in the pod, with certificate hot-reload
- Security context (non-root user, read-only filesystem)
- Resource limits and requests
- Prometheus metrics with ServiceMonitor / PodMonitor
- Support for externally managed Secrets for GitHub App private keys and endpoint bearer tokens
- GitHub App keys held in Azure Key Vault or Vault Transit, signed through a federated identity
- Multiple GitHub App support
- Helm test hooks for deployment validation

## Security

The chart enforces security best practices:
- Runs as non-root user (UID 65534)
- Read-only root filesystem
- No privilege escalation
- Dropped Linux capabilities
- Health probes for auto-recovery
- Private keys are mounted from existing Kubernetes Secrets (never stored in chart values), or never enter the pod at all when held in Azure Key Vault or Vault Transit
- Optional end-to-end TLS with a configurable minimum version and cipher suite allow-list
- Optional mutual TLS, verifying client certificates against a trusted CA bundle
