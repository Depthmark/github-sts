---
title: Installation
description: Install from the OCI package, configure several GitHub Apps, pull from a private registry, and pin the image by digest.
weight: 2
translationKey: helm-chart-installation
---

Each pattern below assumes the prerequisites from the [Quickstart]({{< relref "quickstart" >}}): a namespace, a registered GitHub App, and its private key stored in a Kubernetes Secret you created.

## Install from the OCI package

The chart is published as an OCI artifact. There is no chart repository to add, and no `helm repo update` step.

Choose how used tokens are remembered before you install. By default the chart runs two pods (`replicaCount: 2`) and each pod remembers only the tokens it saw (`jti.backend: memory`), so a stolen OIDC token can be used once per pod. Set `jti.backend: redis` to share one record between pods; the server then refuses every exchange while Redis is unreachable. Give it the Redis URL in `GITHUBSTS_JTI_REDIS_URL` [from a Secret]({{< relref "values#redis-password" >}}), or in `jti.redisUrl` only if the URL has no password, because that value is written to a ConfigMap. Or run a single pod with `replicaCount: 1` and autoscaling off. [Values Reference]({{< relref "values#replay-prevention" >}}) lists the settings.

```bash
helm install github-sts oci://ghcr.io/depthmark/charts/github-sts \
  --namespace github-sts --create-namespace \
  --version {{< version >}} \
  --values values.yaml
```

Every published version is signed with [cosign](https://docs.sigstore.dev/cosign/overview/) and carries a build provenance attestation. Verify both before installing into a production cluster:

```bash
cosign verify ghcr.io/depthmark/charts/github-sts:{{< version >}} \
  --certificate-identity-regexp '^https://github\.com/Depthmark/reusable-workflows/\.github/workflows/helm-package-push\.yml@' \
  --certificate-github-workflow-repository Depthmark/github-sts \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify oci://ghcr.io/depthmark/charts/github-sts:{{< version >}} \
  --repo Depthmark/github-sts \
  --signer-workflow Depthmark/reusable-workflows/.github/workflows/helm-package-push.yml
```

Charts up to 0.2.2 come from the chart's former repository, so these commands refuse them. For those, pass only `--certificate-identity-regexp '^https://github\.com/Depthmark/github-sts-helm/'` and the issuer to `cosign`, and only `--repo Depthmark/github-sts-helm` to `gh`. An admission policy that checks either name must accept the new one before you install a later chart.

To inspect a version without installing it:

```bash
helm show values oci://ghcr.io/depthmark/charts/github-sts --version {{< version >}}
helm template github-sts oci://ghcr.io/depthmark/charts/github-sts --version {{< version >}} --values values.yaml
```

## Configure several GitHub Apps

One deployment can serve several GitHub Apps. Each entry under `github.apps` needs its own App ID and its own Secret, because each App has its own private key.

```bash
kubectl create secret generic github-sts-ci-app \
  --namespace github-sts \
  --from-file=github-app-private-key=./ci-app.private-key.pem

kubectl create secret generic github-sts-release-app \
  --namespace github-sts \
  --from-file=github-app-private-key=./release-app.private-key.pem
```

```yaml
github:
  apps:
    ci:
      appId: "123456"
      existingSecret: github-sts-ci-app
    release:
      appId: "654321"
      existingSecret: github-sts-release-app
      orgPolicyRepo: .github
```

The chart mounts each key at `/etc/github-sts/apps/{app}/{key}` and writes a matching `private_key_path` into the ConfigMap. Nothing is shared between apps, so a client that asks for `app=ci` can never be signed by the release App's key.

The app name is part of the trust policy path. With the values above, a client sending `app=release&identity=deploy` resolves the policy at `.github/sts/release/deploy.sts.yaml` in the target repository. `orgPolicyRepo` lets the `release` App fall back to a policy stored centrally in the organization's `.github` repository; see [Trust Policies]({{< relref "/concepts/trust-policies" >}}) for the resolution order.

`policyResolution` picks which side wins when both repositories define the same identity. It defaults to `org_first`, where the organization's copy is read first and the requesting repository is only a fallback. Set `org_only` to stop reading the requesting repository at all, or `repo_first` for the legacy order that lets a repository override central policy:

```yaml
github:
  apps:
    release:
      appId: "654321"
      existingSecret: github-sts-release-app
      orgPolicyRepo: .github
      policyResolution: org_only
```

The mode only means something with `orgPolicyRepo` set, so the chart refuses `org_first` or `org_only` without one instead of letting the server reject the config after the upgrade succeeds. [Values Reference]({{< relref "values" >}}) documents all three modes.

### Pool several GitHub Apps behind one name

Several GitHub Apps can back a single app name. Each one has its own primary rate-limit budget, so the ceiling on exchanges for that name scales with the number of instances, and the server fails over to another instance when the one it tried is rate-limited or unreachable. Clients are unaffected: they keep sending the one name in `app=`.

```bash
kubectl create secret generic github-sts-checkout-1 \
  --namespace github-sts \
  --from-file=github-app-private-key=./checkout-1.private-key.pem

kubectl create secret generic github-sts-checkout-2 \
  --namespace github-sts \
  --from-file=github-app-private-key=./checkout-2.private-key.pem
```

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
```

`instances` and `appId` are mutually exclusive on one entry, and the chart fails the render rather than letting an ambiguous entry reach the cluster. The keys land at `/etc/github-sts/apps/checkout/{appId}/{key}`, one subdirectory per instance, projected from each instance's own Secret into the single mount the app already owns.

Register every instance as a separate GitHub App and install each one with the same permissions and repository access. The server picks between them freely and does not check that they match, so an instance installed on fewer repositories produces `422` responses on the share of requests it happens to serve.

This form needs a server image that understands `apps.<name>.instances`, meaning github-sts 0.1.1 or later, which is what this chart's `appVersion` pins. An older image rejects the key outright and the pod CrashLoopBackOffs with `field instances not found in type config.AppConfig`. Check [Compatibility]({{< relref "/integrations/compatibility" >}}) before converting an entry, and see [Configuration]({{< relref "/reference/configuration" >}}) for the selection and failover rules, including `rotation`.

### Name the key inside the Secret

`secretPrivateKeyKey` overrides the default key name, which is useful when the Secret is managed by an external secrets operator that dictates its own layout.

```yaml
github:
  apps:
    ci:
      appId: "123456"
      existingSecret: github-sts-ci-app
      secretPrivateKeyKey: tls.key
```

The chart projects only that one key into the pod. Other keys in the same Secret are not mounted.

## Keep App keys in Azure Key Vault

With a `signer`, the App private key stays in Azure Key Vault and github-sts only receives signatures of the App JWT. No Secret holds the key, and the chart mounts none into the pod. This needs github-sts 0.1.3 or later.

### 1. Prepare the vault and the identities

Import each App's PEM into the vault as a key limited to `sign`, then delete the file. Create one user-assigned managed identity per vault, or one for all of them, in the tenant of the vaults it signs in, and grant each the `sign` permission on its own keys and nothing else; let the vault firewall admit the address the pod calls from. [Configuration]({{< relref "/reference/configuration#signer" >}}) gives the import command and the narrowest role.

Add a federated credential to each identity that names this cluster's service account issuer, the audience `api://AzureADTokenExchange`, and the pod's ServiceAccount as subject. For a release named `github-sts` in the namespace `github-sts`, with the chart's own ServiceAccount, that is `system:serviceaccount:github-sts:github-sts`. Several identities can trust the same ServiceAccount. Entra ID fetches the issuer's discovery document and keys, so the issuer must be reachable from the internet.

### 2. Point the apps at their keys

```yaml
cloudIdentities:
  vault-one:
    azure:
      clientId: 00000000-0000-0000-0000-000000000001
      tenantId: 00000000-0000-0000-0000-000000000003

github:
  apps:
    ci:
      appId: "123456"
      signer:
        cloudIdentity: vault-one
        keyId: https://myvault.vault.azure.net/keys/github-app-ci
    release:
      appId: "654321"
      signer:
        cloudIdentity: vault-one
        keyId: https://myvault.vault.azure.net/keys/github-app-release
```

Every app moves at once. A release whose apps mix `signer` and `existingSecret` is refused by the chart, as it would be by the server, so there is never a PEM to fall back to. Pool instances take `signer` the same way, in place of `existingSecret`.

The chart projects a ServiceAccount token for the audience above at `/var/run/secrets/github-sts-azure/token` and sets `AZURE_FEDERATED_TOKEN_FILE`; the client and tenant IDs go into the ConfigMap. It does not rely on the Azure workload identity webhook, and no service account annotation is needed. [Values Reference]({{< relref "values#cloud-identities" >}}) covers several identities.

### 3. Verify

github-sts signs a first App JWT at startup and refuses to start when a key cannot sign. A wrong key identifier, a missing role, a closed firewall, a vault outside its identity's tenant or a federated credential that does not match all show in the pod log before the pod takes traffic:

```bash
kubectl logs --namespace github-sts deploy/github-sts
```

With a NetworkPolicy, allow egress to the vault and to `login.microsoftonline.com` first; [Networking]({{< relref "networking" >}}) shows how.

## Accept tokens from a GitHub.com enterprise issuer

Let one GitHub Enterprise Cloud enterprise reach chosen Apps through its own issuer, with the same identity checks as GitHub.com. Every other App keeps refusing its tokens. This needs github-sts 0.1.3 or later.

### 1. Declare the issuer

List the issuer in `oidc.allowedIssuers` and in `oidc.githubIssuers`, and name the Apps it may reach:

```yaml
github:
  apps:
    deploy:
      appId: "123456"
      existingSecret: github-app-deploy

oidc:
  allowedIssuers:
    - https://token.actions.githubusercontent.com
    - https://token.actions.githubusercontent.com/myorg-enterprise
  githubIssuers:
    - issuer: https://token.actions.githubusercontent.com/myorg-enterprise
      apps:
        - deploy
```

Keep the default issuer in `oidc.allowedIssuers` until no workload uses it. The chart refuses to render an issuer that is missing from `oidc.allowedIssuers` or names an App `github.apps` does not define; [Values Reference]({{< relref "values#enterprise-issuer" >}}) lists every rule.

### 2. Switch the enterprise and its trust policies

Each trust policy names exactly one issuer, so a policy that still names the default issuer denies the enterprise's tokens with `policy_denied` once GitHub switches. Update the policies and turn on `include_enterprise_slug` for the enterprise in the same window. [GitHub Actions]({{< relref "/oidc-issuers/github-actions#enterprise-issuer" >}}) gives the policy and the API call.

### 3. Verify

`/health` lists each declared issuer under `security.github_issuers`, with `require_immutable_subject_claims: true`. It leaves out the Apps, because `/health` can be unauthenticated:

```bash
kubectl run issuer-check --rm -i --restart=Never --namespace github-sts \
  --image=curlimages/curl:8.11.1 -- -sS http://github-sts:8080/health
```

An exchange that requests an App the issuer does not list fails with `403` and `issuer_not_enabled`, before any GitHub call.

## Pull from a private registry

Mirror the image and point the chart at your registry:

```yaml
image:
  registry: registry.internal.example.com
  repository: platform/github-sts

imagePullSecrets:
  - name: internal-registry
```

`image.registry` and `image.repository` are joined, so the example above pulls `registry.internal.example.com/platform/github-sts`.

## Pin the image by digest

`image.tag` defaults to the chart's `appVersion`. A tag is a mutable pointer: whoever can push to the registry can move it. `image.digest` is not.

```bash
crane digest ghcr.io/depthmark/github-sts:{{< version >}}
```

```yaml
image:
  digest: sha256:3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea
```

When `digest` is set the chart renders `repository@digest` and ignores `tag` entirely. Pin by digest in any cluster running admission-time image verification (cosign, Kyverno `verifyImages`, or Sigstore policy-controller), because those policies attest to a digest, not to a tag.

## Load a signed policy bundle

`bundles` adds a Rego layer that runs after the YAML trust policy allows a request and before an installation token is minted. Each entry is written straight into the server configuration, so the fields are the server's snake_case names rather than the chart's camelCase.

The server release this chart's `appVersion` pins supports bundles. [Compatibility]({{< relref "/integrations/compatibility" >}}) lists the verified server, chart, and Action combinations.

### 1. Set the enforcement mode

`bundleEnforcement` is written into every rendered configuration, because the server refuses to start without it. It defaults to `optional`.

```yaml
bundleEnforcement: required
```

`required` is the production posture: the server refuses to start unless a bundle is configured, so removing the `bundles` list breaks the deployment instead of quietly dropping the Rego layer. `optional` lets the server run with no bundle installed, and it says so through a startup warning and through its health, metric, and audit output.

### 2. Configure the bundle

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

The server fetches the bundle itself, at runtime. `imagePullSecrets` covers the kubelet pulling the container image and has no effect here, and a NetworkPolicy that allows egress to the GitHub API does not allow egress to a bundle registry. [Networking]({{< relref "networking" >}}) covers the egress side.

Required mode constrains what an entry may look like, including digest pinning and the signed revision it must declare. [Configuration]({{< relref "/reference/configuration" >}}) is the reference for those rules.

### Mount a file a bundle entry needs

The chart mounts nothing on a bundle's behalf. A local file `ref`, a `registry.auth.password_file`, and a `cosign.public_key_ref` each name a path inside the container, so the file has to arrive through `extraVolumes` and `extraVolumeMounts`.

```bash
kubectl create secret generic github-sts-bundle \
  --namespace github-sts \
  --from-literal=registry-password=ghs_xxxxxxxxxxxxxxxxxxxx \
  --from-file=cosign.pub=./cosign.pub
```

```yaml
extraVolumes:
  - name: bundle
    secret:
      secretName: github-sts-bundle

extraVolumeMounts:
  - name: bundle
    mountPath: /var/run/secrets/bundle
    readOnly: true

bundles:
  - name: enterprise-baseline
    apps: []
    ref: oci://registry.internal.example.com/policy/github-sts@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    expected_policy_revision: "42"
    fail_mode: closed
    registry:
      auth:
        mode: basic
        username: robot$github-sts
        password_file: /var/run/secrets/bundle/registry-password
    cosign:
      public_key_ref: /var/run/secrets/bundle/cosign.pub
```

Registry authentication and cosign verification stay separate. The credential decides whether the pod can fetch the bundle. The cosign fields decide whether the fetched bundle is trusted.

### Verify

Render the ConfigMap to see what the server will read:

```bash
helm template github-sts oci://ghcr.io/depthmark/charts/github-sts \
  --version {{< version >}} --values values.yaml \
  --show-only templates/configmap.yaml
```

Every field you set appears in the rendered block, with the keys of each entry sorted alphabetically. The chart does not validate the entries, so a misspelled field reaches the server unchanged and fails there rather than at render time.

## Install without cluster-wide CRDs

The chart's optional objects each depend on an API group that may not be installed:

| Value | Requires |
|---|---|
| `httproute.enabled` | Gateway API CRDs (`gateway.networking.k8s.io`) |
| `networkPolicy.cilium.enabled` | Cilium CRDs (`cilium.io/v2`) |
| `serviceMonitor.enabled`, `podMonitor.enabled` | Prometheus Operator CRDs (`monitoring.coreos.com/v1`) |

All four default to `false`, so a default install needs no CRD beyond core Kubernetes. Enabling one whose CRD is absent makes `helm install` fail at apply time with `no matches for kind`.

## Verify a change before applying it

`helm template` renders locally without contacting the cluster, which makes it the cheapest way to review a values change:

```bash
helm template github-sts oci://ghcr.io/depthmark/charts/github-sts \
  --version {{< version >}} --values values.yaml \
  | kubectl diff --namespace github-sts -f -
```

## Uninstall

```bash
helm uninstall github-sts --namespace github-sts
```

Helm removes everything it created. The private key Secrets survive, because the chart never owned them. Delete them separately when you are decommissioning the deployment for good.

## Next

- [Networking]({{< relref "networking" >}}) to expose the Service and restrict its egress
- [Values Reference]({{< relref "values" >}}) for every value the chart accepts
- [Rendered Resources]({{< relref "resources" >}}) for what each template produces
