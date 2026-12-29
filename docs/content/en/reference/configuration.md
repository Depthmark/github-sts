---
title: Configuration
description: YAML configuration structure, default values, and complete reference.
weight: 2
translationKey: configuration
---

github-sts is configured through a YAML file, environment variables, or both. Environment variables override values from YAML, making YAML the source of truth for defaults and env vars the right place for secrets and per-environment overrides.

## YAML configuration

Point github-sts at a config file with `GITHUBSTS_CONFIG_PATH`:

```bash
export GITHUBSTS_CONFIG_PATH=/etc/github-sts/config.yaml
```

See [`config/github-sts.example.yaml`](https://github.com/Depthmark/github-sts/blob/main/config/github-sts.example.yaml) in the repo for a complete example; ready-to-use trust-policy templates live in [`config/examples/`](https://github.com/Depthmark/github-sts/tree/main/config/examples).

A minimal local-development config with YAML-only authorization:

```yaml
bundle_enforcement: optional
bundles: []

server:
  port: 8080
  log_level: info

oidc:
  allowed_issuers:
    - https://token.actions.githubusercontent.com
  required_audience: https://sts.example.com
  require_immutable_subject_claims: true

apps:
  default:
    app_id: 123456
    private_key_path: /etc/github-sts/keys/default.pem
    org_policy_repo: .github
    policy_resolution: org_first
```

Valid log levels are lowercase `debug | info | warn | error`. `oidc.allowed_issuers` must contain at least one issuer, and each entry must be an `https` URL (a loopback `http://localhost` or `http://127.0.0.1` is accepted for local tests); an empty list or an `http` URL is a validation error. `oidc.github_issuers` is optional: it gives a GitHub.com enterprise issuer the GitHub identity checks and limits it to the Apps it lists. See [the enterprise issuer]({{< relref "/oidc-issuers/github-actions#enterprise-issuer" >}}). Top-level `bundle_enforcement` is also mandatory. See [Enterprise Rego bundles](#enterprise-rego-bundles) below. The explicit optional/no-bundle posture above emits a startup warning and observable health, metric, and audit signals; production deployments should use required mode.

For production, deploy github-sts with the Helm chart rather than hand-managing this file. See [Helm chart installation]({{< relref "/integrations/helm-chart/installation" >}}).

## App pools (multi-instance rate-limit rotation)

A logical app name (`apps.<name>`) can be backed by a single GitHub App (`app_id` / `private_key` / `private_key_path`, as above) or by a pool of several physical GitHub Apps under `instances:`. Each instance has its own GitHub App credentials and therefore its own independent GitHub primary rate-limit bucket, so a pooled app's effective ceiling on `/sts/exchange` traffic scales with the number of instances. (This "instance" is a physical GitHub App, unrelated to a github-sts server replica; see [Architecture]({{< relref "/concepts/architecture#app-pools-and-failover" >}}).) Callers only ever see the logical app name in `?app=`; which instance served a given request is internal, and shows up only in the `instance` label on metrics and in the audit log (see [Metrics]({{< relref "/reference/metrics#app-pool-metrics" >}})).

```yaml
apps:
  checkout:
    org_policy_repo: ".github"
    instances:
      - name: checkout-1          # optional; defaults to app_id if omitted
        app_id: 111111
        private_key_path: "/etc/github-sts/keys/checkout-1.pem"
      - name: checkout-2
        app_id: 222222
        private_key_path: "/etc/github-sts/keys/checkout-2.pem"
      - name: checkout-3
        app_id: 333333
        private_key_path: "/etc/github-sts/keys/checkout-3.pem"
    rotation:
      strategy: round_robin        # round_robin (default) | rate_limit_aware
      min_remaining_pct: 5         # rate_limit_aware only
      max_attempts: 3              # bound failover fan-out per request
```

By default, github-sts round-robins across a pool's instances, skips any instance the reachability prober currently reports down, and fails over to the next instance when the one it tried returns a retryable error. The rotation takes one turn per token exchange: the exchange's final token mint advances it, and the target lookup and policy reads before that mint start on the member the mint will use. One exchange therefore stays on one member, and mints spread evenly across the pool whatever its size. Retries within one request walk consecutive members. Retryable means a network/timeout error, a 5xx response, or a 403 that carries a rate-limit signal (`Retry-After` or `X-RateLimit-Remaining: 0`); a 422 (the requested permissions or repositories exceed what that installation grants) or any other 4xx is not retried, since trying a different credential cannot fix a permissions mismatch. `rotation.max_attempts` bounds how many instances one request will try (default: pool size, capped at 3).

Rules:

- `instances` and the flat `app_id` / `private_key` / `private_key_path` / `signer` fields are mutually exclusive on one app. A flat-form app is treated as a pool of one.
- `rotation` is only meaningful on a pooled app (`instances` set): setting it on a flat-form app is a validation error, since it would otherwise be YAML that silently did nothing.
- Every instance needs `app_id` and exactly one of `private_key` / `private_key_path` / `signer` (see [Keeping the App key in a key vault](#signer)).
- `app_id` must be unique **within** one app's pool. The same `app_id` reused across two different logical apps' pools is allowed (they already share a rate-limit bucket by construction) but logs a startup warning, since it's more often a copy-paste mistake than an intentional setup.
- `name` is optional and defaults to `app_id` (stringified). Because it becomes a Prometheus label value, it is limited to 100 characters from `[a-zA-Z0-9._/-]`.
- `rotation.strategy` is `round_robin` (default) or `rate_limit_aware`. With `rate_limit_aware`, each request moves to the back of the order any member whose installation for the requested organization is known to be below `rotation.min_remaining_pct`, or out of requests, in a rate limit window that has not reset yet. The member is not removed: it is still tried when every other member fails. Each time a request passes it over without trying it, `githubsts_app_pool_selection_total{outcome="skipped_rate_limited"}` counts it. When every member is low, or nothing is known, the order is plain round robin.
- Quota readings for `rate_limit_aware` come only from responses that spent a request: github-sts's own installation-token calls and the rate limit poller. They can lag behind a fast drain, bounded by `metrics.rate_limit_poll_force_counted_interval`, since the poller's own conditional probe would otherwise go untrustworthy for up to a token's cache lifetime (~55 minutes), and a bucket that only client tokens spend is never visible, so reactive failover stays the backstop. See the [Metrics reference]({{< relref "/reference/metrics" >}}) for where the readings come from. github-sts logs a startup warning when `rate_limit_aware` is set while `metrics.rate_limit_poll_enabled` is off.
- `rotation.min_remaining_pct` (range `[0, 100)`) only applies to `rate_limit_aware`. With `0`, only a member with no requests left is moved back.
- `rotation.max_attempts` defaults to `min(len(instances), 3)` when unset or `0`.

**Operational requirement:** every instance in a pool must be installed with identical permissions and repository access. github-sts treats pool members as interchangeable; it does not currently verify that they actually are, so a misconfigured instance surfaces only as an intermittent 422 or reachability failure on whichever fraction of requests happen to land on it.

## Keeping the App key in a key vault {#signer}

Keep the App private key out of github-sts: name a key held in Azure Key Vault, in Managed HSM or in the Transit secrets engine of HashiCorp Vault, instead of a PEM. github-sts sends the vault a SHA-256 digest and receives the signature of the App JWT, so the key never enters the process. Each key signs as a cloud identity that you define once under `cloud_identities` and name from its `signer`.

```yaml
cloud_identities:
  vault-one:
    azure:
      client_id: 00000000-0000-0000-0000-000000000001
      tenant_id: 00000000-0000-0000-0000-000000000003
  vault-two:
    azure:
      client_id: 00000000-0000-0000-0000-000000000002
      tenant_id: 00000000-0000-0000-0000-000000000003

apps:
  checkout:
    app_id: 111111
    signer:
      cloud_identity: vault-one
      key_id: https://vault-one.vault.azure.net/keys/checkout
  settings:
    instances:
      - app_id: 222222
        signer:
          cloud_identity: vault-two
          key_id: https://vault-two.vault.azure.net/keys/settings
```

Rules:

- `private_key`, `private_key_path` and `signer` are mutually exclusive, and each instance needs exactly one of them. The same `signer` block goes on a flat app or on a pool instance.
- A broker uses one kind of key source: every instance has a `signer`, or every instance has a PEM. A mix stops the broker at startup, and nothing falls back from one kind to the other.
- `signer.cloud_identity` names an entry of `cloud_identities`, and that identity's cloud picks the provider. A name that is not defined, or an identity that no `signer` names, stops the broker at startup.
- `key_id` is the key's identifier in that cloud. For Azure, it is the URL Azure prints, `https://<vault>.vault.azure.net/keys/<name>`, optionally followed by `/<version>`. For Vault, it is the Transit key's path, `<mount>/keys/<name>`. Without a version, github-sts signs with the key's current version, so importing a new version into the vault rotates the key without a configuration change.
- github-sts signs a first App JWT at startup and refuses to start when a key cannot sign, so it reports a wrong identifier, a missing role, an unreachable vault, a vault outside its identity's tenant or an identity that does not trust the pod's token before it takes traffic.
- After startup, github-sts asks the vault for one signature per App instance every 9 minutes, shared by exchanges and the background pollers. A vault outage stops exchanges once the cached App JWT expires; a pool fails over to an instance whose key still signs.

**Cloud identities.** Each entry under `cloud_identities` holds one block, `azure` or `vault`, never both. One broker can sign as identities of both. An `azure` entry is one user-assigned managed identity; for a `vault` entry, see [Signing in Vault Transit](#vault-transit). `azure.client_id` and `azure.tenant_id` are both required, and both are GUIDs: the client ID and tenant ID the identity's Azure resource shows. Every key names its identity, so github-sts has no default identity and ignores `AZURE_CLIENT_ID` and `AZURE_TENANT_ID`. A key's vault must be in its identity's `tenant_id`: Key Vault asks for a token in the vault's own tenant, and github-sts requests tokens only in the identity's, so a vault in another tenant stops the broker at startup with an error that says so. For a vault in another tenant, use an identity created in that tenant. `cloud_identities` is set in YAML only; a `signer` can also be set through [environment variables]({{< relref "/reference/environment-variables#github-app-settings" >}}).

**Authenticating to Azure.** github-sts authenticates by workload identity and nothing else, so no Azure secret exists: it exchanges the pod's projected Kubernetes service account token for each identity. It reads the token's path from `AZURE_FEDERATED_TOKEN_FILE` and refuses to start when that variable is unset. The github-sts Helm chart projects the token and sets the variable; the Azure workload identity webhook does the same for a pod labelled `azure.workload.identity/use: "true"`. For each identity, Azure needs:

1. A federated credential with the cluster's service account issuer, the subject `system:serviceaccount:<namespace>:<service account>` and the audience `api://AzureADTokenExchange`. Several identities can trust the same service account: Microsoft Entra ID exchanges the one token for whichever identity a key names.
2. The `sign` permission on its own keys and nothing else: a custom role holding only `Microsoft.KeyVault/vaults/keys/sign/action`, assigned on each key.
3. A vault firewall that admits the address the broker calls from.

Microsoft Entra ID must be able to read the cluster's issuer; a broker on a cluster that cannot publish it signs in Vault or keeps PEMs. Separate identities split grants and audit logs per vault, but they do not isolate Apps inside one broker: the pod can sign as every identity that trusts its service account. To isolate Apps from each other, run separate brokers with separate service accounts.

**Importing the key.** Import the PEM that GitHub generated into the vault once, then delete it. Limit the key's operations to `sign`, so that no role can use it for anything else:

```bash
az keyvault key import --vault-name vault-one --name checkout \
  --pem-file github-app.pem --ops sign
rm github-app.pem
```

### Signing in Vault Transit {#vault-transit}

Sign App JWTs with a key in Vault's Transit secrets engine. github-sts logs in to Vault through the Kubernetes auth method, with the pod's service account token, then asks Transit for each signature. No Vault token is configured, and github-sts ignores `VAULT_ADDR`, `VAULT_TOKEN` and every other `VAULT_*` variable:

```yaml
cloud_identities:
  transit-one:
    vault:
      address: https://vault.stsexample.com:8200
      auth_mount: kubernetes
      role: github-sts
      token_file: /var/run/secrets/github-sts-vault/token

apps:
  checkout:
    app_id: 111111
    signer:
      cloud_identity: transit-one
      key_id: transit/keys/checkout
```

| Field | Required | What it sets |
|---|---|---|
| `address` | Yes | Vault's `https` URL: a host and an optional port. github-sts refuses `http`, which would send the service account token and the Vault token in clear |
| `auth_mount` | Yes | The path the Kubernetes auth method is mounted at, without the `auth/` prefix |
| `role` | Yes | The Kubernetes auth role that binds the broker's service account |
| `token_file` | Yes | The path of a service account token projected for the audience the role expects. github-sts reads it again at each login, so it picks up a rotated token |
| `ca_cert_file` | No | The path of a PEM file of certificate authorities, for a Vault behind a private one. When unset, github-sts trusts the system's roots |

A missing field or an `http` address stops the broker at startup with an error that names the field. A login or a signature that Vault refuses stops it too, with an error that names the App, the key and the usual cause. Each key logs in on its own and keeps its Vault token until three quarters of the lease have passed.

Set up Vault and the pod. The commands use the default mount paths, `transit` and `kubernetes`:

1. Import the PEM that GitHub generated, once, as a key that no one can export, then delete it. Transit takes the key as base64 PKCS #8:

   ```bash
   openssl pkcs8 -topk8 -nocrypt -in github-app.pem -outform DER | base64 | tr -d '\n' > github-app.b64
   vault transit import transit/keys/checkout @github-app.b64 \
     type=rsa-2048 exportable=false allow_plaintext_backup=false
   rm github-app.b64 github-app.pem
   ```

2. Allow `update` on that key's sign path and nothing else, so the broker can ask for signatures but cannot read, export or change the key:

   ```bash
   vault policy write github-sts-sign - <<'POLICY'
   path "transit/sign/checkout" {
     capabilities = ["update"]
   }
   POLICY
   ```

3. Bind the broker's service account to that policy. `audience` makes Vault refuse a token issued for anything else:

   ```bash
   vault write auth/kubernetes/role/github-sts \
     bound_service_account_names=github-sts \
     bound_service_account_namespaces=github-sts \
     audience=vault \
     token_policies=github-sts-sign \
     token_no_default_policy=true \
     token_ttl=1h
   ```

4. Project a token for that audience into the pod, mount the volume read-only at `/var/run/secrets/github-sts-vault`, and let the pod reach Vault through your network policy. The github-sts Helm chart refuses a `vault` entry up to version 0.1.3:

   ```yaml
   volumes:
     - name: vault-token
       projected:
         sources:
           - serviceAccountToken:
               path: token
               audience: vault
               expirationSeconds: 3600
   ```

## Native TLS and mTLS

github-sts can serve HTTPS directly, but it does not manage certificate lifecycles. TLS is **implicitly enabled** when you provide both a certificate and a key; provide a client CA bundle to require and verify client certificates (mTLS):

```yaml
server:
  port: 8443
  tls:
    cert_file: /etc/github-sts/tls/tls.crt
    key_file: /etc/github-sts/tls/tls.key
    # Optional: enable mTLS by trusting a client CA bundle.
    # client_ca_file: /etc/github-sts/tls/client-ca.crt

    # Optional: enforce TLS 1.3 only (default: "1.2", meaning TLS 1.2 and above).
    # min_version: "1.3"

    # Optional: restrict to specific TLS 1.2 cipher suites (IANA names).
    # Omit to use Go's defaults. Cannot be set when min_version is "1.3".
    # cipher_suites:
    #   - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    #   - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    #   - TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256

    # Optional: poll cert/key files on an interval and reload them when changed,
    # enabling zero-downtime certificate rotation. "0" disables polling (default).
    # Without this, cert rotation requires a process restart.
    # reload_interval: 1h
```

Rules:

- `cert_file` and `key_file` must be set together. Setting one without the other is a validation error.
- `client_ca_file` requires `cert_file` and `key_file`.
- `min_version` accepts `"1.2"` (default) or `"1.3"`. Minimum TLS version is TLS 1.2 when unset.
- `cipher_suites` accepts IANA cipher suite names. Only the non-insecure suites from Go's standard library are valid; unknown or weak names are a validation error. Setting cipher suites together with `min_version: "1.3"` is also a validation error: TLS 1.3 cipher suite selection is not configurable.
- `reload_interval` triggers interval-based polling of the cert and key files. When the files change, they are reloaded in-place without restarting the process. Requires `cert_file` and `key_file`.
- Client verification uses `RequireAndVerifyClientCert` when `client_ca_file` is set.

The recommended deployment model is to terminate TLS at the platform ingress/Gateway when available, and use native TLS for standalone deployments or when re-encrypting Gateway→backend traffic (e.g. Gateway API `BackendTLSPolicy`). See [Security Model]({{< relref "/concepts/security-model" >}}) for the trust-boundary guidance.

## Trust policies

Trust policies are YAML files stored **in the target repository** that define which OIDC identities can request tokens and with what permissions.

**Location:** `.github/sts/{app_name}/{identity}.sts.yaml`

The base path is configurable via `GITHUBSTS_POLICY_BASE_PATH` (default `.github/sts`).

See the [Trust Policies]({{< relref "/concepts/trust-policies" >}}) guide for the full policy schema, examples, and security guidance.

## Enterprise Rego bundles

Top-level `bundle_enforcement` is mandatory and accepts exactly `required` or
`optional`. Omission fails startup, including when `bundles` is empty. Set
`GITHUBSTS_BUNDLE_ENFORCEMENT` to override the YAML value.

Enterprise bundles run after the target trust policy allows and before the
GitHub token mint. An evaluated deny wins across the mandatory baseline and all
applicable additive bundles.

### Required production mode

Required mode needs exactly one globally applicable baseline, represented by
`apps: []`. Every configured bundle in required mode must be an OCI reference
pinned exactly to `@sha256:<64 lowercase hex>` and must use cosign keyless or
public-key verification. It must also declare the signed revision expected in
that digest. The global baseline must use `fail_mode: closed`.

```yaml
bundle_enforcement: required

bundles:
  - name: enterprise-baseline
    apps: []
    # Placeholder digest: replace it with the promoted bundle digest.
    ref: oci://ghcr.io/depthmark/github-sts-policy@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    expected_policy_revision: "42"
    poll_interval: 5m
    max_staleness: 10m
    fail_mode: closed
    cosign:
      certificate_identity_regexp: '^https://github\.com/Depthmark/github-sts-policy/\.github/workflows/release\.yml@refs/heads/main$'
      certificate_oidc_issuer: https://token.actions.githubusercontent.com
```

An app-scoped bundle has a nonempty list such as `apps: [release]`. It is
additive: the global baseline still evaluates for that app, and every applicable
bundle must allow. Required-mode pinning and verification rules apply to these
additive bundles too, including `expected_policy_revision`.

`expected_policy_revision` is a quoted positive base-10 `uint64` string. Zero,
signs, whitespace, leading zeroes, non-digits, and overflow are rejected. The
bundle must be built with the same authoritative OPA manifest revision:

```bash
opa build --revision 42 -b policy -o bundle.tar.gz
```

The broker verifies one OCI signature storage format: a standardized Sigstore
bundle published as an OCI 1.1 referrer, which cosign v3 produces by default.
The legacy `sha256-<digest>.sig` tag and the transitional OCI 1.1 referrer are
not verified, and a bundle carrying only one of those is treated as unsigned.
See [Compatibility]({{< relref "/integrations/compatibility" >}}) for the
producer requirements.

Transparency verification is always on. There is no configuration setting,
environment variable, or flag that disables Rekor, SCT, or timestamp checking in
either format, in keyless or public-key mode.

The cosign signature covers the OCI artifact containing `.manifest`. The broker
compares that manifest revision with `expected_policy_revision` before swapping
the runtime snapshot. A mismatch or missing revision fails initial installation;
on reload, the previous engine, digest, and revision remain active.

The mandatory baseline exposes the fixed documents
`data.sts.enterprise.v1.decision` and
`data.sts.enterprise.v1.metadata`. Metadata must be an object with:

- `contract_version: v1`
- `policy_revision` exactly matching the canonical `.manifest.revision`
- A `controls` array containing `immutable_identity` and `permission_boundary`
- An `admission` object containing a known-good `app`, `identity`, exact
  `source` and `target` owner/repository ID pairs, and a nonempty bounded
  `permissions` object

Before installing a baseline candidate, the broker requires the declared
admission context to allow, then independently mutates it for malformed-input,
missing-identity, unknown-source, and unknown-permission probes. Every negative
probe must produce an explicit deny. A missing or malformed fixed document,
invalid metadata, failed probe, pull/signature failure, or compile failure
prevents initial installation; a failed reload leaves the previously admitted
bundle in place.

The exchange input includes canonical `source_identity` and `target_identity`,
the typed `yaml_policy.github` relationship, exact requested permissions,
`requested.repository_ids`, and `requested.organization_wide`. The engine
overwrites `authorization.cross_org_exceptions` with only active records that
passed Go admission; callers and Rego modules cannot add records there.

Cross-org exception admission rejects unknown/missing fields, malformed IDs or
permissions, duplicate contexts, identical owner/approver identities, future
creation, and lifetimes over 30 days.

An expired record does not stop the broker from starting or from reloading the
bundle. It stops granting at its `expires_at`, even if bundle refresh fails: the
example baseline denies the exchange it covered with
`sts.relationship.cross_org`, and every other exchange keeps working. The broker
logs one warning that names the `exception_id`, and counts the record under
`githubsts_bundle_policy_exceptions_total{status="expired"}` when the bundle
exposes an `inventory` document. To renew an exception, replace its record: a
second record for the same source, target, app and identity is refused as a
duplicate, even when the first one has expired.

Write rules against `input.authorization.cross_org_exceptions`, never against
`data.sts.enterprise_config.v1.cross_org_exceptions`. The broker removes expired
records from the data document only when it loads the bundle, so a rule that
reads the data can keep granting after `expires_at`, until the next successful
load.

`cross_org_exceptions` is a field on the enterprise bundle's own data
document (`data.sts.enterprise_config.v1`, built into the OCI bundle
alongside the Rego, not something a caller passes at request time). A full
document, the shape of
[`policies/example_data.json`](https://github.com/Depthmark/github-sts/blob/main/policies/example_data.json)
used by the enterprise baseline's conformance tests, looks like this:

```json
{
  "sts": {
    "enterprise_config": {
      "v1": {
        "contract_version": "v1",
        "approved_source_owner_ids": {"123456": true, "9001": true},
        "approved_target_owner_ids": {"123456": true},
        "apps": {
          "default": {
            "permission_ceiling": {"contents": "write", "deployments": "write", "statuses": "write"},
            "targets": {
              "123456": {
                "repositories": {
                  "456789": {
                    "permission_ceiling": {"contents": "write", "deployments": "write", "statuses": "write"},
                    "identities": {
                      "deploy": {"permission_ceiling": {"contents": "write", "deployments": "write", "statuses": "write"}}
                    }
                  }
                }
              }
            }
          }
        },
        "cross_org_exceptions": [
          {
            "exception_id": "xorg-deploy-2026-08",
            "rule_id": "sts.relationship.cross_org",
            "source": {"owner_id": "9001", "repository_id": "9002"},
            "target": {"owner_id": "123456", "repository_id": "456789"},
            "app": "default",
            "identity": "deploy",
            "permission_ceiling": {"contents": "read", "deployments": "write", "statuses": "write"},
            "owner": "platform@example.com",
            "approved_by": "security@example.com",
            "reason": "org-a deploy workflow publishes releases into org-b/repo-b",
            "created_at": "2026-08-01T00:00:00Z",
            "expires_at": "2026-08-20T00:00:00Z"
          }
        ],
        "org_wide_grants": []
      }
    }
  }
}
```

Every source owner ID and target owner ID that appears anywhere in
`cross_org_exceptions` must also be listed (`true`) in
`approved_source_owner_ids` / `approved_target_owner_ids`, or the enterprise
baseline denies with `sts.context.unknown` before it even reaches the
cross-org rule. `org_wide_grants` must stay an empty array. See
[Organization-level scope]({{< relref "/concepts/trust-policies#organization-level-scope" >}}):
the broker rejects it non-empty at startup until organization-wide grants are
covered by mandatory enterprise policy. This data document is authored and
reviewed by whoever owns the enterprise policy bundle (typically a
platform/security team), built into the signed OCI bundle, and is the
"organization level" of authorization: individual repo trust policies cannot
grant cross-organization access on their own once `bundle_enforcement:
required` is in effect.

### Explicit optional development example

Optional mode does not require enterprise-policy participation. In this
no-bundle development form, exchanges are authorized only by YAML trust
policies:

```yaml
bundle_enforcement: optional
bundles: []
```

Optional mode may use a mutable OCI tag only with an explicit opt-in:

```yaml
bundle_enforcement: optional

bundles:
  - name: local-policy
    apps: []
    ref: oci://localhost:5000/github-sts-policy:dev
    allow_mutable_ref: true
    cosign:
      skip_verification: true
```

`cosign.skip_verification: true` and `file:///...` refs are for optional local
development only and are rejected in required mode. Digest-pinned optional OCI
refs must not set `allow_mutable_ref`; mutable tags must set it to `true`.
Mutable tags are resolved once to a digest before verification and pull so the
verified artifact is the artifact compiled and evaluated.

Optional bundles may omit both `expected_policy_revision` and manifest revision
for legacy development use. If either value is present it must use the canonical
format, and a configured expectation must match the manifest.

### Revision promotion checks

The broker is intentionally stateless and does not persist a highest-seen
revision. Release and deployment CI must compare the candidate against the tuple
from a trusted release or protected base branch. Set `BROKER_VERSION` to a
reviewed broker release or commit:

```bash
go run github.com/depthmark/github-sts/cmd/github-sts-bundle@${BROKER_VERSION} check-promotion \
  --mode=deployment \
  --current-revision="$CURRENT_REVISION" \
  --current-digest="$CURRENT_DIGEST" \
  --candidate-revision="$CANDIDATE_REVISION" \
  --candidate-digest="$CANDIDATE_DIGEST"
```

`release` mode requires a higher revision. `deployment` mode also accepts the
exact same revision/digest tuple as a no-op. Both modes reject a lower revision,
the same revision with different bytes, or one digest claiming two revisions.
Digests passed to this command are raw OCI manifest digests in canonical
`sha256:<64 lowercase hex>` form. Never derive the trusted current tuple from
candidate pull-request content. This command compares supplied tuples; CI must
first verify the candidate signature and confirm that its manifest and rendered
`expected_policy_revision` produce the supplied candidate tuple.

The first policy publication has no prior tuple to compare. Establish revision
`1` through the same protected review and signature process, then require the
comparison for every later release and deployment change.

### Optional posture signals

Optional posture is deliberately visible:

| Signal | Value |
|---|---|
| Startup log | Warning that enterprise bundle enforcement is explicitly optional; reports whether authorization is YAML-only |
| `/health.security` | `bundle_enforcement: optional`; `yaml_only_authorization_possible: true` only when at least one configured App lacks global or App-scoped bundle coverage |
| `/metrics` | `githubsts_bundle_enforcement_required 0` (`1` in required mode) |
| Exchange audit | `bundle_enforcement: optional` on every event; bundle digest/decisions are absent when no bundle evaluates |
