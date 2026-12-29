---
title: Values Reference
description: Every value the github-sts chart accepts, with its default and its effect on the rendered manifests.
weight: 3
translationKey: helm-chart-values
---

This page is the configuration contract for the chart. It is checked against `deploy/helm/github-sts/values.yaml` on every pull request, so a value that exists here exists in the chart, and a value the chart accepts appears here.

Most values that configure the *server* are written into the ConfigMap and read by the process at `/etc/github-sts/config.yaml`. Endpoint bearer tokens are the exception: the chart stores them in a Secret and injects them through environment variables. Values that configure the *deployment* only affect the Kubernetes objects. The tables note which is which where it matters.

<!-- values:begin -->

## GitHub Apps

Required. A deployment with no app configured starts, serves `/health`, and rejects every exchange.

| Value | Default | Effect |
|---|---|---|
| `github.apps` | `{}` | Map of app name to app configuration. The map key is the app name a client sends as `app=`, and the directory a trust policy is read from. Each entry is backed by one GitHub App (`appId` with `existingSecret` or `signer`) or by a pool of several (`instances`), and optionally takes `secretPrivateKeyKey`, `orgPolicyRepo`, `policyResolution`, and `rotation`. |

Each entry accepts the following fields:

<!-- values:pause -->

| Field | Required | Effect |
|---|---|---|
| `appId` | One of `appId` / `instances` | Numeric GitHub App ID. Written to the ConfigMap as an integer. |
| `existingSecret` | With `appId`, one of `existingSecret` / `signer` | Name of a Secret in the release namespace holding the App's private key. The chart never creates this Secret and no value accepts key material. |
| `secretPrivateKeyKey` | No | Key inside that Secret. Defaults to `github-app-private-key`. Only this key is projected into the pod. |
| `signer` | With `appId`, one of `existingSecret` / `signer` | The App key held in a key vault, as `keyId`, and the `cloudIdentity` that signs with it. Nothing is mounted for it. See [Sign in Azure Key Vault](#sign-in-azure-key-vault) and [Sign in Vault Transit](#sign-in-vault-transit) below. |
| `instances` | One of `appId` / `instances` | List of GitHub Apps backing this one name. See [Pool several GitHub Apps behind one name](#pool-several-github-apps-behind-one-name) below. Mutually exclusive with `appId`. |
| `rotation` | No | Instance selection settings. Only valid alongside `instances`; the server rejects it on a single-App entry, and so does the chart. |
| `orgPolicyRepo` | No | Repository that holds organization-level trust policies, typically `.github`. Omit to resolve policies only from the target repository. |
| `policyResolution` | No | Which repository wins when both hold a policy for the same identity. See [Choose which policy wins a collision](#choose-which-policy-wins-a-collision) below. Only meaningful alongside `orgPolicyRepo`. |

<!-- values:resume -->

### Pool several GitHub Apps behind one name

An entry backed by `instances` spreads exchanges for that app name across several physical GitHub Apps, each with its own primary rate-limit budget. Callers keep sending the one logical name in `app=`; which instance served a request appears only in the `github_app_instance` metric label and in the audit log. [Configuration]({{< relref "/reference/configuration" >}}) documents how the server selects and fails over between them.

```yaml
github:
  apps:
    checkout:
      orgPolicyRepo: .github
      instances:
        - name: checkout-1
          appId: "111111"
          existingSecret: github-sts-checkout-1
        - name: checkout-2
          appId: "222222"
          existingSecret: github-sts-checkout-2
      rotation:
        strategy: round_robin
        maxAttempts: 2
```

Pooled apps need a server image that understands `apps.<name>.instances`, meaning github-sts 0.1.1 or later, which is what this chart's `appVersion` pins. An older image rejects the key outright and the pod CrashLoopBackOffs with `field instances not found in type config.AppConfig`, so check `image.tag` before converting an entry.

<!-- values:pause -->

Each entry in `instances` accepts:

| Field | Required | Effect |
|---|---|---|
| `appId` | Yes | Numeric GitHub App ID. Must be unique within the pool; the chart rejects a duplicate. |
| `existingSecret` | One of `existingSecret` / `signer` | Secret holding this instance's private key. Instances may share a Secret as long as their `appId`s differ. |
| `secretPrivateKeyKey` | No | Key inside that Secret. Defaults to `github-app-private-key`. |
| `signer` | One of `existingSecret` / `signer` | This instance's key held in a key vault, as `keyId`, and the `cloudIdentity` that signs with it. |
| `name` | No | Label for this instance in metrics and audit events. Defaults to `appId`. It becomes a Prometheus label value, so it is limited to 100 characters from `[a-zA-Z0-9._/-]`. |

And `rotation` accepts:

| Field | Default | Effect |
|---|---|---|
| `strategy` | `round_robin` | `round_robin` or `rate_limit_aware`. With `rate_limit_aware`, each request moves to the back of the order any member whose installation for the requested organization is known to be below `minRemainingPct`, or out of requests; that member is still tried when every other one fails. Its readings come from the rate limit poller (`metrics.rateLimitPoll`) and from github-sts's own GitHub calls, so they can lag behind a fast drain, and failover on a live rate limit response stays the backstop. |
| `minRemainingPct` | unset | `rate_limit_aware` only, in `[0, 100)`. Unset or `0` moves back only a member with no requests left. |
| `maxAttempts` | unset | Bound on how many instances one request tries before failing. Left unset, the server defaults it to the pool size, capped at 3. |

<!-- values:resume -->

Every instance in a pool must be installed with the same permissions and repository access. The server treats pool members as interchangeable and does not verify that they are, so a mismatched instance shows up as intermittent `422` responses on the fraction of requests that land on it.

### Choose which policy wins a collision

With `orgPolicyRepo` set, an identity can be defined twice: once in the repository making the request, once in the organization's policy repository. `policyResolution` decides which one the server reads.

<!-- values:pause -->

| Mode | Effect |
|---|---|
| `org_first` | Reads the organization repository first and falls back to the requesting repository. The organization wins a collision. This is the default whenever `orgPolicyRepo` is set, and the right choice for a central policy repository meant as the source of truth. |
| `repo_first` | Reads the requesting repository first and falls back to the organization repository. The repository wins a collision, so a repository owner can override central policy. Legacy behaviour, kept for compatibility. |
| `org_only` | Reads the organization repository only. The requesting repository is never consulted, which forbids self-service policies outright. |

<!-- values:resume -->

`org_first` and `org_only` both read the organization repository, so the chart rejects either one on an entry with no `orgPolicyRepo` rather than letting the server fail the same check at startup. `repo_first` is accepted without one, but has no effect: with no organization repository to fall back to, only the requesting repository can be consulted.

```yaml
github:
  apps:
    release:
      appId: "12345"
      existingSecret: github-sts-release
      orgPolicyRepo: .github
      policyResolution: org_only
```

Leaving `policyResolution` unset writes no `policy_resolution` key, so the server applies its own default. [Trust Policies]({{< relref "/concepts/trust-policies" >}}) covers what each mode means for policy authors.

### Sign in Azure Key Vault

Keep the App private key out of the pod: name a key held in Azure Key Vault with `signer` instead of a Secret, on an entry or a pool instance. github-sts sends the vault a SHA-256 digest and receives the signature of the App JWT, and the chart mounts no key into the pod, so a stolen pod, ConfigMap, or node disk yields no App key. Each `signer` names the [cloud identity](#cloud-identities) that signs with its key.

```yaml
cloudIdentities:
  vault-one:
    azure:
      clientId: 00000000-0000-0000-0000-000000000001
      tenantId: 00000000-0000-0000-0000-000000000003
github:
  apps:
    default:
      appId: "123456"
      signer:
        cloudIdentity: vault-one
        keyId: https://myvault.vault.azure.net/keys/github-app-default
```

<!-- values:pause -->

| Field | Required | Effect |
|---|---|---|
| `cloudIdentity` | Yes | Name of the `cloudIdentities` entry that signs with this key. Its cloud picks the provider. The chart fails the render on a name that is not defined. |
| `keyId` | Yes | The key's identifier as Azure prints it, `https://<vault>.vault.azure.net/keys/<name>`, optionally followed by `/<version>`. Without a version github-sts signs with the key's current version, so importing a new version rotates the key with no chart change. |

<!-- values:resume -->

A release uses one kind of key source. Every instance of every app has a `signer`, or every one has an `existingSecret`, and the chart refuses a mix just as the server does at startup. Nothing falls back from one kind to the other.

`signer` needs a github-sts image that knows `cloud_identities`, 0.1.3 or later. The chart refuses to render a signer on its default image while its `appVersion` is older. An explicit `image.tag` or `image.digest` is your choice of image and is not checked: an older one rejects the key at startup, and the pod CrashLoopBackOffs with `field signer not found in type config.AppConfig`. [Configuration]({{< relref "/reference/configuration#signer" >}}) covers importing the key and the role each identity needs.

### Sign in Vault Transit {#sign-in-vault-transit}

Keep the App private key in the Transit secrets engine of HashiCorp Vault: give the cloud identity a `vault` block, and name the key by its path. github-sts logs in to Vault with a ServiceAccount token the chart projects, so no Vault token is configured.

```yaml
cloudIdentities:
  transit-one:
    vault:
      address: https://vault.stsexample.com:8200
      authMount: kubernetes
      role: github-sts
      audience: vault
      # Only for a Vault behind a private certificate authority.
      caCertFile: /etc/vault-ca/ca.crt
github:
  apps:
    default:
      appId: "123456"
      signer:
        cloudIdentity: transit-one
        keyId: transit/keys/github-app-default
extraVolumes:
  - name: vault-ca
    configMap:
      name: vault-ca
extraVolumeMounts:
  - name: vault-ca
    mountPath: /etc/vault-ca
    readOnly: true
```

<!-- values:pause -->

| Field | Required | Effect |
|---|---|---|
| `vault.address` | Yes | Vault's `https` URL, a host and an optional port. The chart refuses `http`, which would send the ServiceAccount token and the Vault token in clear. |
| `vault.authMount` | Yes | The path Vault's Kubernetes auth method is mounted at, without the `auth/` prefix. |
| `vault.role` | Yes | The Kubernetes auth role that binds the release's ServiceAccount. |
| `vault.audience` | Yes | The audience the role expects. The chart projects a token for it alone, so the Kubernetes API server refuses that token, and so does a Vault role that expects another audience. Give each Vault its own audience to keep one from replaying the token at another. |
| `vault.caCertFile` | No | The path, in the pod, of the certificate authority that signed Vault's certificate. Mount the file with `extraVolumes` and `extraVolumeMounts`. When unset, github-sts trusts the system's roots. |
| `signer.keyId` | Yes | The path of the Transit key, `<mount>/keys/<name>`. github-sts signs with the key's latest version, so importing a new version rotates the key with no chart change. |

<!-- values:resume -->

[Configuration]({{< relref "/reference/configuration#vault-transit" >}}) gives the commands that import the key and create the policy and the role. Skip its last step: the chart projects the token. The install notes print the ServiceAccount and namespace each role has to bind, and the sign paths its policy has to allow.

A `vault` entry needs github-sts 0.2.0 or later. The chart refuses to render one on its default image while its `appVersion` is older. An explicit older `image.tag` or `image.digest` is not checked, and the pod CrashLoopBackOffs with `field vault not found in type config.CloudIdentityConfig`.

## Cloud identities

Read only when a `signer` names an entry; until then the chart renders none of it into the pod. Each entry holds one block, `azure` or `vault`, and one release can sign as identities of both.

An `azure` entry is one user-assigned managed identity, and one release can sign as several, for example one per vault, each holding the sign permission on its own keys only. An identity signs only in vaults of its own `tenantId`: Key Vault asks for a token in the vault's tenant, and github-sts requests tokens only in the identity's, so a key in another tenant's vault stops the pod at startup with an error that says so. For such a vault, create the identity in that vault's tenant.

| Value | Default | Effect |
|---|---|---|
| `cloudIdentities` | `{}` | Map of identity name to identity. An `azure` entry holds `clientId` and `tenantId`, both required GUIDs, the values the identity's Azure resource shows. A `vault` entry holds the fields listed in [Sign in Vault Transit](#sign-in-vault-transit). The chart fails the render on a malformed field, on an entry with both blocks and on an entry no `signer` names, as the server would refuse each at startup. |

github-sts authenticates by workload identity only, so no Azure secret and no Vault token is configured. For `azure` entries, the chart projects one ServiceAccount token for the audience `api://AzureADTokenExchange` at `/var/run/secrets/github-sts-azure/token` and sets `AZURE_FEDERATED_TOKEN_FILE`; Microsoft Entra ID exchanges that token for whichever identity a key names. No webhook is needed, so the same values work on any cluster whose service account issuer Entra ID can read. Each identity's federated credential names that issuer, the subject `system:serviceaccount:<namespace>:<serviceAccount>` of the ServiceAccount the pod runs as, and the audience above; the install notes print the subject to register.

For `vault` entries, the chart projects one token per entry, for that entry's `audience`, at `/var/run/secrets/github-sts-vault/<name>/token`. The entry's name is a directory there, so the chart refuses one that holds a `/` or starts with a dot. Each token lasts one hour; the kubelet renews it, and github-sts reads the file again at every login.

The pod can sign as every identity that trusts its ServiceAccount. Separate identities split grants and audit logs per vault; to isolate Apps from each other, run separate releases.

## Release identity

| Value | Default | Effect |
|---|---|---|
| `nameOverride` | `""` | Replaces the chart name in `app.kubernetes.io/name` and in generated object names. |
| `fullnameOverride` | `""` | Replaces the generated object name outright. Set this when the release name would produce an awkward prefix. |
| `commonLabels` | `{}` | Labels merged into every object the chart renders. Use it for ownership or cost-allocation labels. |
| `podAnnotations` | `{}` | Annotations added to the pod template, alongside the `checksum/config` annotation the chart already sets. |
| `podLabels` | `{}` | Labels added to the pod template. Selector labels are not affected, so adding one here does not orphan running pods. |

## Image

| Value | Default | Effect |
|---|---|---|
| `image.registry` | `"ghcr.io"` | Registry host, joined to `repository` with a slash. |
| `image.repository` | `"depthmark/github-sts"` | Image path within the registry. |
| `image.tag` | `""` | Image tag. Empty means the chart's `appVersion`, which is the version the chart was tested against. Ignored when `digest` is set. |
| `image.digest` | `""` | Digest in `sha256:<hex>` form. When set the chart renders `repository@digest`, which is what admission-time verification with cosign, Kyverno, or policy-controller attests to. A tag can be moved by anyone who can push; a digest cannot. |
| `image.pullPolicy` | `"IfNotPresent"` | Kubelet pull policy. With a digest pull the kubelet treats the reference as immutable and skips re-pulling regardless of this value. |
| `imagePullSecrets` | `[]` | List of `name` entries for pulling from a private registry. |

## Workload

| Value | Default | Effect |
|---|---|---|
| `replicaCount` | `1` | Replicas, when `autoscaling.enabled` is false. The default of 1 keeps the in-memory `jti.backend` replay protection whole: with more than one pod, a used token works again on the others. Scale out with `jti.backend: redis`. |
| `revisionHistoryLimit` | `5` | Old ReplicaSets kept for `kubectl rollout undo`. Every config change rolls the pods, because the pod template carries a checksum of the ConfigMap, so history accumulates faster here than in a typical chart. `0` disables rollback. |
| `terminationGracePeriodSeconds` | `30` | Seconds between SIGTERM and SIGKILL. Must exceed `server.shutdownTimeout` plus probe drain time, or in-flight exchanges are cut off during a rolling update. |
| `resources` | `{}` | Container requests and limits. Empty means unbounded, which leaves the pod in the `BestEffort` QoS class and first in line for eviction. Set both in production. |
| `nodeSelector` | `{}` | Node label selector for scheduling. |
| `tolerations` | `[]` | Taint tolerations for scheduling. |
| `affinity` | `{}` | Affinity and anti-affinity rules. |
| `topologySpreadConstraints` | `[]` | Spread constraints. Pair with `replicaCount` above 1 to keep replicas off one node or one zone. |
| `extraEnv` | `[]` | Additional container environment variables, in the core `EnvVar` shape. The chart already sets `GITHUBSTS_CONFIG_PATH`. |
| `extraVolumes` | `[]` | Additional pod volumes. |
| `extraVolumeMounts` | `[]` | Additional container volume mounts. The root filesystem is read-only, so any path the process must write to needs a volume here. |

## Availability

| Value | Default | Effect |
|---|---|---|
| `pdb.enabled` | `true` | Renders a PodDisruptionBudget, so a node drain cannot evict every replica at once. |
| `pdb.minAvailable` | `1` | Replicas that must stay available during a voluntary disruption. Mutually exclusive with `maxUnavailable`. |
| `pdb.maxUnavailable` | `null` | Replicas that may be unavailable during a voluntary disruption. Set this or `minAvailable`, never both. |
| `autoscaling.enabled` | `false` | Renders a HorizontalPodAutoscaler and drops `replicas` from the Deployment, handing replica count to the HPA. |
| `autoscaling.minReplicas` | `2` | Lower bound for the HPA. |
| `autoscaling.maxReplicas` | `10` | Upper bound for the HPA. |
| `autoscaling.targetCPUUtilizationPercentage` | `80` | CPU utilization target. Requires a CPU request in `resources`, since utilization is a percentage of the request. |
| `autoscaling.behavior` | `{}` | The `autoscaling/v2` `behavior` block. Use it to slow scale-down or to cap scale-up so a burst of exchanges cannot fan out replicas faster than GitHub's rate limit allows. |

## Probes

All three probes hit the container's port. Liveness uses `/health`; readiness and startup use `/ready`. The transport follows `probes.mode` below.

| Value | Default | Effect |
|---|---|---|
| `probes.mode` | `"auto"` | Probe transport. `auto` uses `httpGet`, over HTTPS when `tls.enabled` is on, and `tcpSocket` when `tls.clientAuth.enabled` is on. `httpGet` and `tcpSocket` force one. A `tcpSocket` probe only proves the port accepts connections, so forcing it hides an unready server. |
| `probes.startup.enabled` | `false` | Adds a startup probe. While it runs, liveness and readiness are suspended, which is what lets a slow cold start avoid a liveness restart loop. Enable it when JWKS fetching or a large JTI cache restore can outlast the liveness budget. |
| `probes.startup.initialDelaySeconds` | `0` | Delay before the first startup attempt. Usually 0, because the threshold already provides the budget. |
| `probes.startup.periodSeconds` | `5` | Seconds between startup attempts. |
| `probes.startup.timeoutSeconds` | `3` | Per-attempt timeout. |
| `probes.startup.failureThreshold` | `30` | Attempts before the kubelet restarts the container. Maximum startup time is `failureThreshold * periodSeconds`, 150 seconds by default. |
| `probes.liveness.enabled` | `true` | Adds a liveness probe on `/health`. A failure restarts the container. |
| `probes.liveness.initialDelaySeconds` | `10` | Delay before the first liveness attempt. |
| `probes.liveness.periodSeconds` | `30` | Seconds between liveness attempts. |
| `probes.liveness.timeoutSeconds` | `3` | Per-attempt timeout. |
| `probes.liveness.failureThreshold` | `3` | Consecutive failures before a restart. |
| `probes.readiness.enabled` | `true` | Adds a readiness probe on `/ready`. A failure removes the pod from Service endpoints without restarting it. |
| `probes.readiness.initialDelaySeconds` | `5` | Delay before the first readiness attempt. |
| `probes.readiness.periodSeconds` | `10` | Seconds between readiness attempts. |
| `probes.readiness.timeoutSeconds` | `3` | Per-attempt timeout. |
| `probes.readiness.failureThreshold` | `3` | Consecutive failures before the pod leaves the endpoint list. |

## Security context and identity

The defaults satisfy Pod Security Admission `restricted`. Weakening any of them is a deliberate decision, not a tuning step.

| Value | Default | Effect |
|---|---|---|
| `podSecurityContext.runAsNonRoot` | `true` | Refuses to start the pod if the image resolves to UID 0. |
| `podSecurityContext.runAsUser` | `65534` | UID for every container in the pod, matching the distroless `nonroot` image. |
| `podSecurityContext.runAsGroup` | `65534` | Primary GID, so the process inherits no group membership from the image. Some otherwise non-root images still ship `gid=0`. |
| `podSecurityContext.fsGroup` | `65534` | Group applied to mounted volumes. |
| `podSecurityContext.seccompProfile` | `{"type":"RuntimeDefault"}` | Pod-level seccomp profile. |
| `securityContext.allowPrivilegeEscalation` | `false` | Blocks setuid binaries from raising privileges. |
| `securityContext.readOnlyRootFilesystem` | `true` | Makes the root filesystem read-only. The chart mounts `emptyDir` volumes for `/tmp` and, when `audit.fileEnabled` is true, for the audit directory. |
| `securityContext.capabilities.drop` | `["ALL"]` | Linux capabilities dropped from the container. |
| `securityContext.seccompProfile` | `{"type":"RuntimeDefault"}` | Container-level seccomp profile, overriding the pod-level one. |
| `serviceAccount.create` | `true` | Renders a dedicated ServiceAccount instead of reusing `default`. |
| `serviceAccount.name` | `""` | Name of the ServiceAccount. Empty means the generated object name when `create` is true, and `default` when it is false. |
| `serviceAccount.annotations` | `{}` | Annotations on the ServiceAccount, such as an IRSA or Workload Identity binding. |
| `serviceAccount.automountServiceAccountToken` | `false` | Off by default: the server talks to GitHub, never to the Kubernetes API, so a projected API token in the pod would be reachable credential material with no legitimate use. |

## Service and routing

See [Networking]({{< relref "networking" >}}) for worked examples.

| Value | Default | Effect |
|---|---|---|
| `service.type` | `"ClusterIP"` | Service type. |
| `service.port` | `8080` | Port the Service listens on. |
| `service.targetPort` | `8080` | Container port. Also written into the ConfigMap as the port the server binds. |
| `service.appProtocol` | `""` | Value of `appProtocol` on the Service port. Empty means `https` when `tls.enabled` is on, and no field at all otherwise. |
| `service.annotations` | `{}` | Service annotations, such as internal load balancer hints. |
| `ingress.enabled` | `false` | Renders an Ingress. |
| `ingress.className` | `""` | `ingressClassName` on the Ingress. |
| `ingress.annotations` | `{}` | Ingress annotations, such as `cert-manager.io/cluster-issuer`. |
| `ingress.hosts` | host `github-sts.example.com`, path `/sts/` with `pathType: Prefix` | Host and path rules. Replace the placeholder host before enabling. The default path publishes the exchange endpoint only; `/` also publishes `/health`, `/ready`, and `/metrics`. |
| `ingress.tls` | `[]` | TLS blocks. An Ingress with no TLS block serves the exchange endpoint over plaintext HTTP, which exposes the bearer OIDC token in transit. |
| `httproute.enabled` | `false` | Renders a Gateway API HTTPRoute. Requires the Gateway API CRDs. |
| `httproute.parentRefs` | `[]` | Gateways the route attaches to. |
| `httproute.hostnames` | `[]` | Hostnames the route matches. |
| `httproute.paths` | path `/sts/` with `type: PathPrefix` | Path matches the route forwards. Scoped like `ingress.hosts`. May not be empty: Gateway API reads a rule with no matches as matching every path, so the chart fails to render instead. |
| `httproute.port` | `8080` | Backend Service port the route forwards to. |
| `httproute.annotations` | `{}` | HTTPRoute annotations. |

## TLS and mTLS

Off by default: the pod serves plain HTTP and TLS terminates at the Ingress or the Gateway. See [TLS and mTLS]({{< relref "tls" >}}) for when to move termination into the pod and what changes when you do.

| Value | Default | Effect |
|---|---|---|
| `tls.enabled` | `false` | Serves HTTPS from the pod. Mounts `existingSecret`, writes `server.tls` into the ConfigMap, renames the container and Service port to `https`, and points the probes, the monitors, and the test hooks at HTTPS. Requires a server image that supports `server.tls`. |
| `tls.existingSecret` | `""` | Secret holding the serving certificate and key. Required when `tls.enabled` is true, and the render fails without it. The chart never creates it and no value accepts key material. |
| `tls.certKey` | `"tls.crt"` | Key inside that Secret holding the PEM certificate chain. |
| `tls.keyKey` | `"tls.key"` | Key inside that Secret holding the PEM private key. |
| `tls.mountPath` | `"/etc/github-sts-tls"` | Where the certificate material is mounted. A directory of its own by default, which keeps it out of the configuration mount at `/etc/github-sts` and the per-app key mounts beneath it. Any path the container does not already use works. |
| `tls.minVersion` | `"1.2"` | Minimum accepted TLS version, `"1.2"` or `"1.3"`. Under TLS 1.3 the suites are not configurable, and clients that cannot speak 1.3 are rejected, including the BusyBox image the test hooks use by default. |
| `tls.cipherSuites` | `[]` | TLS 1.2 cipher suite allow-list, as IANA names. Empty means the Go defaults: ECDHE key exchange throughout, AES-GCM and ChaCha20-Poly1305 preferred, AES-CBC with a SHA-1 MAC still accepted. Setting it with `minVersion: "1.3"` is rejected, so the chart fails the render. |
| `tls.reloadInterval` | `""` | Certificate reload poll interval, as a Go duration. Empty keeps the certificate the process read at startup, so a renewal only applies on the next restart. |
| `tls.clientAuth.enabled` | `false` | Requires and verifies a client certificate on every connection, `/health`, `/ready`, and `/metrics` included. Probes fall back to `tcpSocket` and the test hooks stop rendering, because neither caller can present one. |
| `tls.clientAuth.existingSecret` | `""` | Secret holding the trusted client CA bundle. Empty means `tls.existingSecret`, which is where cert-manager writes `ca.crt` next to the serving certificate. |
| `tls.clientAuth.caKey` | `"ca.crt"` | Key inside that Secret holding the PEM CA bundle. |

## NetworkPolicy

Both policy kinds default to off. Enable the one your CNI implements, or both.

| Value | Default | Effect |
|---|---|---|
| `networkPolicy.allowKubeDns` | `true` | Adds a DNS egress rule on UDP and TCP 53 to whichever policy kinds are enabled. Without it no hostname resolves and every exchange fails. |
| `networkPolicy.native.enabled` | `false` | Renders a `networking.k8s.io/v1` NetworkPolicy with `policyTypes: [Ingress, Egress]`. Anything not listed is denied. |
| `networkPolicy.native.from` | `[]` | Peers allowed to reach the Service port. An empty list denies all in-cluster ingress, which also blocks `helm test`. |
| `networkPolicy.native.cidrs` | `[]` | CIDR ranges allowed for egress on TCP 443. The native API cannot match by hostname, so GitHub and JWKS ranges must be listed and maintained by hand. |
| `networkPolicy.native.extraIngress` | `[]` | Extra rules merged into the policy, in `NetworkPolicyIngressRule` shape. |
| `networkPolicy.native.extraEgress` | `[]` | Extra rules merged into the policy, in `NetworkPolicyEgressRule` shape. |
| `networkPolicy.cilium.enabled` | `false` | Renders a `cilium.io/v2` CiliumNetworkPolicy. Requires the Cilium CRD. |
| `networkPolicy.cilium.fromEndpoints` | `[]` | Endpoint selectors allowed to reach the Service port. |
| `networkPolicy.cilium.fqdns` | `[]` | FQDN selectors allowed for egress on TCP 443, each a `matchName` or `matchPattern` map. |
| `networkPolicy.cilium.deriveJwksHostsFromIssuers` | `true` | Appends every `oidc.allowedIssuers` host and every `oidc.trustedJwksHosts` value to the FQDN allow-list, so adding an issuer does not silently break its key fetch. Disable to manage `fqdns` by hand. |
| `networkPolicy.cilium.deriveSignerHosts` | `true` | Allows egress to every vault a `signer` signs in: for Azure, the host of each `keyId` and `login.microsoftonline.com` on TCP 443; for Vault, the host and port of the identity's `address`. A Vault that runs in this cluster needs an `extraEgress` rule instead. github-sts refuses to start when a key cannot sign, so an unreachable vault stops the rollout. Disable to manage `fqdns` and `extraEgress` by hand. |
| `networkPolicy.cilium.extraIngress` | `[]` | Extra ingress rules merged into the policy. |
| `networkPolicy.cilium.extraEgress` | `[]` | Extra egress rules merged into the policy. |

## Server and logging

| Value | Default | Effect |
|---|---|---|
| `server.shutdownTimeout` | `"10s"` | Graceful shutdown budget, as a Go duration. Must stay below `terminationGracePeriodSeconds`. |
| `server.trustForwardedHeaders` | `false` | Reads the client IP from `X-Forwarded-For`. Enable only behind a proxy that overwrites the header, because a trusted header on a directly reachable server lets a caller forge the IP that rate limiting and audit records key on. |
| `logging.level` | `"info"` | Application log level: debug, info, warn, or error. |
| `logging.suppressHealthLogs` | `true` | Drops access log lines for `/health`, `/ready`, and `/metrics`, which otherwise dominate the log at probe frequency. |

## Trust policy and OIDC

| Value | Default | Effect |
|---|---|---|
| `policy.basePath` | `".github/sts"` | Directory in the target repository holding trust policies. A policy resolves to `{basePath}/{app}/{identity}.sts.yaml`. |
| `policy.cacheTtl` | `"60s"` | How long a fetched policy is reused. Higher values cut GitHub API calls; lower values shorten the window in which a revoked policy is still honored. |
| `oidc.allowedIssuers` | `["https://token.actions.githubusercontent.com"]` | Issuers whose tokens are accepted. A token whose `iss` is not listed is rejected before any policy lookup. Keep this list as short as the deployment allows. |
| `oidc.requireImmutableSubjectClaims` | `true` | Requires GitHub.com Actions tokens to carry immutable owner and repository IDs in `sub` (`repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:...`). This matches the broker's own default, so the rendered key changes nothing until you turn it off. It governs only the `sub` format: the signed `repository_id` and `repository_owner_id` claims are mandatory for every GitHub.com token regardless. It describes the default issuer only: an issuer in `oidc.githubIssuers` always requires the immutable subject, and other issuers are unaffected. Repositories created before 2026-07-15 keep the name-only subject until they opt in via the Actions OIDC setting or the REST API, and are rejected with `github_identity_immutable_subject_required` until they do. Turn it off only as a temporary migration posture — the name-only subject is vulnerable to repository namespace reuse — and alert on the `githubsts_oidc_immutable_subject_claims_required` gauge, which drops to 0. |
| `oidc.githubIssuers` | `[]` | GitHub.com enterprise issuers, each with the GitHub identity checks of the default issuer and a bounded list of Apps it may reach. Empty renders no key. See [Accept a GitHub.com enterprise issuer](#enterprise-issuer). |
| `oidc.requiredAudience` | `""` | Server-wide required `aud` claim, checked before policy lookup and before JTI reservation. Empty means per-policy `audience:` enforcement only. Set it to this deployment's public URL, so one permissive policy file cannot accept a token minted for another relying party. |
| `oidc.trustedJwksHosts` | `{}` | Per-issuer JWKS host allow-list. By default the JWKS `Host` header is pinned to the issuer host, so a forged DNS answer cannot redirect a signing-key fetch. This map is the exception for issuers that publish keys elsewhere, such as `accounts.google.com` serving from `www.googleapis.com`. Keys are full issuer URLs, values are host lists. |

### Accept a GitHub.com enterprise issuer {#enterprise-issuer}

Let the workflows of one GitHub Enterprise Cloud enterprise reach chosen Apps with the same identity checks as GitHub.com. An enterprise that set `include_enterprise_slug` signs its tokens with its own issuer, `https://token.actions.githubusercontent.com/<slug>`. Declared in `oidc.githubIssuers`, that issuer gets the signed claim checks of the default issuer with the immutable subject always required, and github-sts denies its tokens with `issuer_not_enabled`, before any GitHub call, for every App not in `apps`.

```yaml
oidc:
  allowedIssuers:
    - https://token.actions.githubusercontent.com
    - https://token.actions.githubusercontent.com/myorg-enterprise
  githubIssuers:
    - issuer: https://token.actions.githubusercontent.com/myorg-enterprise
      apps:
        - deploy
```

<!-- values:pause -->

| Field | Required | Effect |
|---|---|---|
| `issuer` | Yes | The enterprise issuer exactly as it appears in `iss`, `https://token.actions.githubusercontent.com/<enterprise-slug>`. It must also be listed in `oidc.allowedIssuers`. The chart refuses the default issuer, which needs no declaration, and every issuer of another form, such as a GitHub Enterprise Server one. |
| `apps` | Yes | Keys of `github.apps` this issuer's tokens may reach, at least one. A token from this issuer that requests any other App is denied, whatever its trust policy says. |

<!-- values:resume -->

The chart refuses to render an issuer missing from `oidc.allowedIssuers`, an issuer declared twice, and an App that `github.apps` does not define, as the server refuses to start on each. The issuer shares the default issuer's keys on the same host, so it needs no `oidc.trustedJwksHosts` entry, and the Cilium policy allows that host once. Listed in `oidc.allowedIssuers` alone, the same issuer stays a generic issuer: its tokens get no GitHub identity checks, and its trust policies cannot use the `github` block.

`oidc.githubIssuers` needs a github-sts image that knows `oidc.github_issuers`, 0.1.3 or later. The chart refuses to render an issuer on its default image while its `appVersion` is older, and renders no key while the list is empty, so a release that declares none stays loadable on an older image. An explicit `image.tag` or `image.digest` is your choice of image and is not checked: an older one rejects the key at startup, and the pod CrashLoopBackOffs with `field github_issuers not found in type config.OIDCConfig`. [GitHub Actions]({{< relref "/oidc-issuers/github-actions#enterprise-issuer" >}}) covers the trust policy and turning the issuer on in GitHub.

## Policy bundles

A bundle layers Rego on top of the YAML trust policy. The server evaluates every applicable bundle after the trust policy allows a request and before it mints a GitHub installation token, and a deny from any of them rejects the exchange.

`bundleEnforcement` is not optional in the way the bundle list is: the server requires the key and refuses to start without a valid value, so the chart always writes it.

| Value | Default | Effect |
|---|---|---|
| `bundleEnforcement` | `"optional"` | Enforcement mode, `optional` or `required`. `optional` runs whatever `bundles` lists and falls back to YAML-only authorization when the list is empty. `required` makes the Rego layer a startup precondition: at least one bundle configured, an `expected_policy_revision` per entry, an `oci://` ref pinned to `@sha256:` plus 64 hexadecimal characters, `allow_mutable_ref` and `cosign.skip_verification` left false, and `fail_mode: closed` on any bundle applying to every app. |
| `bundles` | `[]` | Rego bundles, passed through to the top-level `bundles:` key of the server configuration without validation or renaming. Entries therefore use the server's snake_case field names rather than the chart's camelCase. Empty means no bundle runs and the trust policy is the only gate. |

```yaml
bundles:
  - name: enterprise-baseline
    apps: []
    ref: oci://ghcr.io/example/github-sts-policy@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    expected_policy_revision: "42"
    poll_interval: 5m
    max_staleness: 10m
    fail_mode: closed
    cosign:
      certificate_identity_regexp: '^https://github\.com/example/github-sts-policy/\.github/workflows/release\.yml@refs/heads/main$'
      certificate_oidc_issuer: https://token.actions.githubusercontent.com
```

The server release this chart's `appVersion` pins supports bundles.

Registry authentication and cosign verification are separate settings. `registry.auth` decides whether the pod can fetch a bundle. `cosign` decides whether a fetched bundle is trusted. Setting the first does not set the second, and a bundle pulled over an authenticated connection is still unverified policy code until the cosign fields are in place.

Three fields name a path inside the container rather than a remote location: a local file `ref`, `registry.auth.password_file`, and `cosign.public_key_ref`. The chart mounts nothing for them. Mount the file with `extraVolumes` and `extraVolumeMounts`, then point the field at the mount path. [Installation]({{< relref "installation" >}}) has a worked example.

`fail_mode` decides what happens once a bundle passes `max_staleness` without a successful refresh. `closed` refuses the exchange. `open` evaluates the stale bundle and emits a warning and a metric on every request. The remaining fields belong to the server rather than to the chart, so their reference and their evaluation semantics live in [Configuration]({{< relref "/reference/configuration" >}}).

Changing `bundles` changes the ConfigMap, and the pod template carries a checksum of it, so the change rolls the pods.

## Replay prevention

| Value | Default | Effect |
|---|---|---|
| `jti.backend` | `"memory"` | Where consumed token IDs are recorded: `memory` or `redis`. `memory` is per-pod, so the chart refuses to render with more than one pod (`replicaCount` or `autoscaling.maxReplicas` above 1) unless this is `redis`. |
| `jti.redisUrl` | `""` | Redis connection URL, written to the ConfigMap as is. Use it only for a URL with no password. [Keep the Redis password in a Secret](#redis-password) covers the others. When `backend` is `redis`, the server does not start without one of the two. |
| `jti.ttl` | `"1h"` | How long a consumed token ID is remembered. Keep it at or above the longest accepted token lifetime, or a token becomes replayable before it expires. |

### Keep the Redis password in a Secret {#redis-password}

Store a Redis URL that has a password in a Secret you create. The chart copies `jti.redisUrl` into the ConfigMap as is, so anyone who can read ConfigMaps in the namespace, or the release values, can read a password in it.

```bash
kubectl create secret generic github-sts-redis \
  --namespace github-sts \
  --from-literal=redis-url='redis://:example%2Fpassword@redis.example.com:6379/0'
```

Leave `jti.redisUrl` empty, and give the Secret to the server as `GITHUBSTS_JTI_REDIS_URL`:

```yaml
jti:
  backend: redis
extraEnv:
  - name: GITHUBSTS_JTI_REDIS_URL
    valueFrom:
      secretKeyRef:
        name: github-sts-redis
        key: redis-url
```

Percent-encode the reserved characters in the password: `/` becomes `%2F`, `%` becomes `%25`, and `#` becomes `%23`. A server that cannot parse the URL exits and writes the whole URL to its log, password included.

The Secret is outside the rendered chart, so changing it does not trigger a rollout. Restart the Deployment to load the new URL.

## Rate limiting

| Value | Default | Effect |
|---|---|---|
| `rateLimit.enabled` | `false` | Enables per-IP rate limiting on `/sts/exchange` and `/sts/v1/trust-policy/validate`, with one budget for both. |
| `rateLimit.rate` | `10` | Sustained requests per second per IP. |
| `rateLimit.burst` | `20` | Burst allowance per IP. |
| `rateLimit.exemptCidrs` | `[]` | CIDR ranges exempt from the limit. Exempt only ranges you control: the limit is keyed on the client IP, which is only as trustworthy as `server.trustForwardedHeaders` makes it. |

## Audit

| Value | Default | Effect |
|---|---|---|
| `audit.fileEnabled` | `false` | Also writes the audit stream to a file. The chart mounts a 100 MiB `emptyDir` for it, because the root filesystem is read-only. Any caller can fill that volume, and the kubelet then evicts the pod. |
| `audit.filePath` | `"/var/log/github-sts/audit.json"` | Path inside the container. Its parent directory is what the chart mounts, so changing this moves the mount with it. |
| `audit.bufferSize` | `1024` | Channel buffer for asynchronous audit writes. |

The server writes one audit line per exchange to stdout, with `"log_channel":"audit"`, whether the file is on or off. Ship the container log off the node with a log collector to keep the audit trail.

Keep `logging.level` at `info` or `debug`. The level filters the audit lines on stdout too: `warn` drops every successful exchange, and `error` also drops most refusals. With the file off, nothing else records them.

Turn the file on when you need the three fields that the audit lines on stdout do not carry: `remote_ip`, `user_agent`, and `jti`, the token ID.

```yaml
audit:
  fileEnabled: true
```

The file makes the pod easier to take down. Nothing rotates it, the server audits a request that carries no token, and one such request can write a line of about 1 MB. Around 100 of them pass the 100 MiB limit, and the kubelet evicts the pod. At its default rate, `rateLimit.enabled` delays this by seconds and does not prevent it, so turn the file on only where you trust every caller that reaches the pod. The `emptyDir` is deleted with the pod, so ship the file off the node as well.

## Endpoint authentication

| Value | Default | Effect |
|---|---|---|
| `endpointAuth.existingSecret` | `""` | Existing Secret in the release namespace that holds endpoint tokens. When set, the chart does not create an endpoint-auth Secret and ignores `endpointAuth.healthToken` and `endpointAuth.metricsToken`. Combining it with the deprecated `metrics.authToken` makes rendering fail rather than dropping that token silently. Set `probes.mode` to `tcpSocket` when liveness is enabled and `endpointAuth.healthKey` is set, because the chart cannot read an external Secret to construct an HTTP probe header. |
| `endpointAuth.healthKey` | `"health-auth-token"` | Key in the endpoint-auth Secret that holds the `/health` bearer token. Clearing it declares that `existingSecret` holds no health token. |
| `endpointAuth.metricsKey` | `"metrics-auth-token"` | Key in the endpoint-auth Secret that holds the `/metrics` bearer token. Clearing it declares that `existingSecret` holds no metrics token. |
| `endpointAuth.healthToken` | `""` | Bearer token required on `GET /health`. Empty leaves `/health` unauthenticated. The chart stores a non-empty value in its endpoint-auth Secret. Ignored when `existingSecret` is set. `/ready` stays unauthenticated, so startup and readiness probes do not use this token. |
| `endpointAuth.metricsToken` | `""` | Bearer token required on `GET /metrics`. Empty leaves `/metrics` unauthenticated. The chart stores a non-empty value in its endpoint-auth Secret. Ignored when `existingSecret` is set. Configure the matching monitor `bearerTokenSecret` when Prometheus scrapes this endpoint. |

Kubernetes HTTP probes cannot take an HTTP header value from a Secret. To authenticate the liveness probe, the chart copies an inline `endpointAuth.healthToken` into the `Authorization` header in the Deployment and Pod specifications. Anyone who can read those objects can read the health token. Use a distinct metrics token: its value is not inlined into the Pod specification. The server and Helm test hook receive it through a `secretKeyRef`, and each monitor refers to it with a Secret key selector.

The chart cannot read `endpointAuth.existingSecret`, so the two key names stand in for its contents. A non-empty key asserts the Secret carries that token; clearing a key says it does not. This matters most for the monitors: the Prometheus Operator resolves `bearerTokenSecret` eagerly and drops a scrape target whose key is missing, so an external Secret that holds only a health token needs `endpointAuth.metricsKey: ""` to keep the chart from pointing Prometheus at a key that does not exist. Clearing `endpointAuth.healthKey` likewise leaves `/health` unauthenticated, which lets the liveness probe stay on `httpGet`. Rendering fails when both keys are cleared, because `existingSecret` would then have no effect at all.

Endpoint token references in the Deployment use `secretKeyRef.optional: true`. If `endpointAuth.existingSecret` or one of its keys is missing, the pod still starts without that environment variable. The server treats the resulting empty token as authentication disabled, so this behavior fails open. Verify the Secret name and each key you intend to configure after deployment.

Changing an inline token changes the chart-owned Secret checksum and rolls the pods. The contents of `endpointAuth.existingSecret` are outside the rendered chart, so rotating that Secret does not trigger a rollout. Restart the Deployment or configure a Secret reloader to put the new token into the environment.

## Metrics

| Value | Default | Effect |
|---|---|---|
| `metrics.enabled` | `true` | Serves Prometheus metrics on `/metrics` and enables the chart's metrics test hook. |
| `metrics.authToken` | `""` | Deprecated alias for `endpointAuth.metricsToken`. It remains functional and is stored in the chart-owned endpoint-auth Secret, not the ConfigMap. Combining it with `endpointAuth.metricsToken` or `endpointAuth.existingSecret` makes rendering fail, because the deprecated value would otherwise be discarded without warning. |
| `metrics.rateLimitPoll.enabled` | `true` | Probes each pool member's installation rate limit bucket on a timer with a conditional `GET /emojis` request, so remaining quota is visible before exchanges start failing and `rate_limit_aware` pools have readings to route on. |
| `metrics.rateLimitPoll.interval` | `"60s"` | Probe interval. Only the first probe per token spends a request; later probes are answered with a free `304 Not Modified`. |
| `metrics.rateLimitPoll.forceCountedInterval` | `""` | Longest a probe may answer from a cached `304` before it pays for another counted read. A `304` carries no usable reading for an installation token, so this bounds how stale the quota view behind `rate_limit_aware` gets, at one spent request per instance each time it forces a read. `"0s"` makes every probe counted. Empty leaves the key out of the rendered config, and the server's default, `5m`, applies. Set it only on github-sts 0.1.2 or later: older images reject the key. |
| `metrics.reachabilityProbe.enabled` | `true` | Probes GitHub API reachability on a timer, which separates an egress failure from a policy failure during an incident. |
| `metrics.reachabilityProbe.interval` | `"30s"` | Reachability probe interval. |

### ServiceMonitor

Requires the Prometheus Operator CRDs. Scrapes through the Service.

| Value | Default | Effect |
|---|---|---|
| `serviceMonitor.enabled` | `false` | Renders a ServiceMonitor. |
| `serviceMonitor.namespace` | `""` | Namespace for the object. Empty means the release namespace. |
| `serviceMonitor.labels` | `{}` | Extra labels, typically the label your Prometheus instance selects on. |
| `serviceMonitor.annotations` | `{}` | Extra annotations. |
| `serviceMonitor.interval` | `"30s"` | Scrape interval. |
| `serviceMonitor.scrapeTimeout` | `"10s"` | Scrape timeout. Keep it below the interval. |
| `serviceMonitor.path` | `"/metrics"` | Metrics path. |
| `serviceMonitor.bearerTokenSecret` | `{}` | Secret `name` and `key` for the bearer token Prometheus presents. When empty and metrics authentication is configured, defaults to the endpoint-auth Secret and `endpointAuth.metricsKey`. |
| `serviceMonitor.metricRelabelings` | `[]` | Relabeling applied to scraped samples. |
| `serviceMonitor.relabelings` | `[]` | Relabeling applied to the target before scraping. |
| `serviceMonitor.honorLabels` | `false` | Lets scraped labels win over target labels on collision. |
| `serviceMonitor.scheme` | `""` | Scrape scheme. Empty means `https` when `tls.enabled` is on, and `http` otherwise. |
| `serviceMonitor.tlsConfig` | `{}` | TLS settings for the scrape. Empty with `tls.enabled` on means `insecureSkipVerify: true`, because Prometheus connects to the Pod IP and a serving certificate carries no SAN for it. Supply `ca` and `serverName` to authenticate the target, and `cert` with `keySecret` when `tls.clientAuth.enabled` is on. |

### PodMonitor

The alternative to ServiceMonitor: scrapes pods directly, which is what you want when the Service is not the scrape path.

| Value | Default | Effect |
|---|---|---|
| `podMonitor.enabled` | `false` | Renders a PodMonitor. |
| `podMonitor.namespace` | `""` | Namespace for the object. Empty means the release namespace. |
| `podMonitor.labels` | `{}` | Extra labels, typically the label your Prometheus instance selects on. |
| `podMonitor.annotations` | `{}` | Extra annotations. |
| `podMonitor.interval` | `"30s"` | Scrape interval. |
| `podMonitor.scrapeTimeout` | `"10s"` | Scrape timeout. Keep it below the interval. |
| `podMonitor.path` | `"/metrics"` | Metrics path. |
| `podMonitor.bearerTokenSecret` | `{}` | Secret `name` and `key` for the bearer token Prometheus presents. When empty and metrics authentication is configured, defaults to the endpoint-auth Secret and `endpointAuth.metricsKey`. |
| `podMonitor.metricRelabelings` | `[]` | Relabeling applied to scraped samples. |
| `podMonitor.relabelings` | `[]` | Relabeling applied to the target before scraping. |
| `podMonitor.honorLabels` | `false` | Lets scraped labels win over target labels on collision. |
| `podMonitor.scheme` | `""` | Scrape scheme. Empty means `https` when `tls.enabled` is on, and `http` otherwise. |
| `podMonitor.tlsConfig` | `{}` | TLS settings for the scrape. Empty with `tls.enabled` on means `insecureSkipVerify: true`, because Prometheus connects to the Pod IP and a serving certificate carries no SAN for it. Supply `ca` and `serverName` to authenticate the target, and `cert` with `keySecret` when `tls.clientAuth.enabled` is on. |

The Prometheus Operator resolves `bearerTokenSecret` in the namespace that contains the ServiceMonitor or PodMonitor. If `serviceMonitor.namespace` or `podMonitor.namespace` differs from the release namespace, mirror the token Secret into the monitor namespace. Keep the generated name and key, or set `bearerTokenSecret` to the mirrored Secret's `name` and `key`.

## Tracing

OTLP trace export. Spans need github-sts 0.1.2 or later, which is what this chart's `appVersion` pins. 0.1.1 accepts the same settings and starts the exporter, but emits no spans. The chart omits the whole `tracing:` section from the rendered config when disabled, so pinning an older `image.tag` stays safe.

The server emits one root server span per request, opened by the `otelhttp` handler that sits outermost in the middleware chain. The span is named by route (`POST /sts/exchange`, never the raw path, because a path carries repository names and would make span names unbounded) and carries `http.route` alongside roughly thirty `sts.*` and `github.*` attributes: app and instance, scope, identity, result, OIDC issuer and subject, source and target repository with owners and IDs, the four-set permission chain (installation, policy, requested, granted), policy provenance, the bundle decision, client address and user agent. They are built from the same audit event as the audit line, at the one point every exit path of the handler funnels through, so a span and its audit record cannot describe the same exchange differently.

A policy denial leaves the span status `Unset` rather than `Error`. A denial is a working broker doing its job, and marking it `Error` would make span-derived error rates track how often the trust policy fired. The authorization outcome lives in the `sts.result` attribute instead, where every result stays distinguishable. `Error` is reserved for a cache fault, an upstream GitHub error, and the bundle conditions that fail closed with a 503.

Probe and scrape paths (`/health`, `/ready`, `/healthz`, `/readyz`, `/metrics`) are filtered and produce no spans, so a one-second kubelet probe cannot outnumber real exchanges in your backend. An inbound `traceparent` is honoured rather than replaced by a fresh root, so an exchange joins the calling workflow's trace. The OTel HTTP metrics that `otelhttp` would otherwise emit are pinned off, so nothing appears alongside the chart's `githubsts_` metrics.

Each stage of an exchange is a child of the root span, so a slow exchange shows where the time went: `sts.oidc.validate`, `sts.jti.reserve`, `github.target.resolve`, `sts.policy.load`, `sts.policy.evaluate`, `sts.bundle.evaluate` and `sts.token.issue`, among others. GitHub work nests below them (`github.app_pool.attempt`, then `github.token.mint`), and the outbound requests to GitHub, OIDC discovery and JWKS carry OpenTelemetry HTTP client spans. A stage that never ran, because an earlier one rejected the request, has no span. The server's [tracing guide]({{< relref "/operations/tracing" >}}) lists every span and how to read a failed exchange.

Traces are sampled diagnostics; the audit log remains the system of record for authorization decisions. The `trace_id` widening to 32 hex characters is independent of this setting: it arrived with v0.1.1 and applies whether tracing is on or off.

Turning export on is two values:

```yaml
tracing:
  enabled: true
  endpoint: otel-collector.observability:4317
```

| Value | Default | Effect |
|---|---|---|
| `tracing.enabled` | `false` | Exports OTLP traces. When false the server installs a no-op tracer, so instrumentation costs effectively nothing. |
| `tracing.endpoint` | `""` | Collector address as bare `host:port`, no scheme. Required when tracing is enabled. The chart appends the protocol default port (4317 grpc, 4318 http) when you omit one, and rejects a URL during rendering: the server passes this to the OTLP exporter's `WithEndpoint`, which takes an address, so a scheme would fail at export time with an empty trace backend as the only symptom. Use `localhost:4317` for a sidecar collector, and brackets for an IPv6 literal (`[::1]:4317`). |
| `tracing.protocol` | `"grpc"` | OTLP transport, `grpc` or `http`. |
| `tracing.insecure` | `true` | Exports over plaintext. True by default because the intended hop is to an in-cluster collector on the pod network, where there is no certificate to verify. Set it to false when exporting straight to a vendor endpoint over the internet. |
| `tracing.sampleRatio` | `1.0` | Head sampling ratio, applied `ParentBased` so an inbound sampling decision is respected. Keep it at `1.0` and tail-sample in the Collector: the exchange result is unknown when a head sampler runs, so sampling here discards denials and failovers at random — the traces most worth keeping. |
| `tracing.timeout` | `"10s"` | Per-export timeout. This always wins over `OTEL_EXPORTER_OTLP_TIMEOUT`, which the server never consults. |
| `tracing.serviceName` | `""` | `service.name` resource attribute. Empty uses the server default, `github-sts`. Set it when two releases export to the same backend and have to be told apart. |
| `tracing.environment` | `""` | `deployment.environment` resource attribute. Omitted from the config when empty. |
| `tracing.headersSecret.name` | `""` | Existing Secret holding authentication headers for a collector that requires them. Rendered as an `OTEL_EXPORTER_OTLP_HEADERS` environment variable rather than written into the ConfigMap, which any holder of `get configmaps` can read. Empty disables the variable. |
| `tracing.headersSecret.key` | `"otlp-headers"` | Key inside that Secret. The value uses OTLP header syntax: comma-separated `key=value` pairs, such as `api-key=abc,x-tenant=acme`. |

Rotating the header Secret does not restart the pods: the `checksum/config` annotation does not cover it. Roll the Deployment yourself after a rotation.

### Egress when a NetworkPolicy is rendered

With `networkPolicy.native.enabled` or `networkPolicy.cilium.enabled`, egress is default-deny and spans are dropped with no error anywhere. The chart cannot derive the rule, because a DNS name does not reveal the collector's pod labels. Add one for your collector:

```yaml
networkPolicy:
  native:
    extraEgress:
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: observability
        ports:
          - port: 4317
            protocol: TCP
  cilium:
    extraEgress:
      - toEndpoints:
          - matchLabels:
              io.kubernetes.pod.namespace: observability
        toPorts:
          - ports:
              - port: "4317"
                protocol: TCP
```

### Collector as a sidecar

With the OpenTelemetry Operator installed, inject a sidecar and point the chart at loopback. No chart-side collector configuration is involved:

```yaml
podAnnotations:
  sidecar.opentelemetry.io/inject: "true"
tracing:
  enabled: true
  endpoint: localhost:4317
```

## Helm tests

The `helm test` hook Pods. See [Rendered Resources]({{< relref "resources" >}}) for what each one asserts.

| Value | Default | Effect |
|---|---|---|
| `tests.enabled` | `true` | Renders the test hook Pods. They are created by `helm test`, never by `helm install`. Skipped automatically when `tls.clientAuth.enabled` is on, since the hooks hold no client certificate. |
| `tests.image` | `"busybox:1.37"` | Image the hooks run. The hook script uses `curl` when the image provides it and falls back to `wget`. BusyBox speaks TLS 1.2 only, so `tls.minVersion: "1.3"` needs a curl image here. |

<!-- values:end -->

Enabling both monitors double-scrapes the same series. Pick one.

## Next

- [Rendered Resources]({{< relref "resources" >}}) for what these values produce
- [Networking]({{< relref "networking" >}}) for the routing and policy values in context
- [Configuration]({{< relref "/reference/configuration" >}}) for what the server does with the rendered config file
