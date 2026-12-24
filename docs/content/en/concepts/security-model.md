---
title: Security Model
description: Trust boundaries, least privilege, audience binding, replay prevention, explicit subject scoping, logging expectations, and threat model.
weight: 2
translationKey: security-model
---

## Design principles

github-sts is built on five security principles:

### 1. Zero stored credentials

github-sts never stores OIDC tokens, GitHub PATs, or long-lived credentials. The only secret it can hold is the GitHub App private key, mounted from a secret store (Kubernetes Secret, Vault). With a [signer]({{< relref "/reference/configuration#signer" >}}) it holds none: the key stays in Azure Key Vault or in Vault Transit, and github-sts only receives signatures of the App JWT.

### 2. Least privilege

Every token exchange is mediated by a **trust policy** that sets the most the requesting workload can receive. If no policy matches, the exchange is rejected: no fallback grants broad access.

The policy is a ceiling rather than a fixed grant. A caller may request a subset of it, or a lower level, and receive a token limited to exactly that ([Requesting less privilege]({{< relref "/reference/api#requesting-less-privilege" >}})). Because narrowing can only reduce privilege, it needs no opt-in: a request naming a permission the policy does not grant, or a level above what it grants, is rejected with `400` before any token is minted. This lets one policy serve both a read-only job and a job that writes, instead of forcing a choice between a second policy and an over-privileged token.

Narrowing is enforced by GitHub, not merely requested from it. The broker reads the `permissions` object GitHub returns when creating the token and compares it against what was asked for. A grant broader than the request increments `githubsts_github_token_permission_divergence_total{direction="above_requested"}` and logs a warning, so a token that silently exceeds its request is visible rather than assumed impossible.

#### How a token is scoped {#how-a-token-is-scoped}

Each token github-sts returns covers one repository and at most the permissions its trust policy grants, however widely the GitHub App is permitted and installed. Take an App registered with `contents: write` and `actions: write`, installed on every repository of `myorg`, and this policy in `myorg/myrepo/.github/sts/default/ci.sts.yaml`:

```yaml
issuer: https://token.actions.githubusercontent.com
claim_pattern:
  ref: refs/heads/main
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
```

| Request from a `main` workflow of `myorg/myrepo` | Result |
|---|---|
| `scope=myorg/myrepo` | A token with `contents: read` and `metadata: read` on `myorg/myrepo` only. It has no `actions` permission and reaches no other repository. |
| `scope=myorg/myrepo` with `permissions: {"contents": "read"}` | The same token |
| `scope=myorg/myrepo` with `permissions: {"actions": "write"}` | `400 bad_request`: the App holds `actions: write`, but the policy does not grant it |
| `scope=myorg/otherrepo` | Decided by the policy in `myorg/otherrepo`, not this one. A copy of this policy there is denied with `403 policy_denied`, because its `github.target` pins the repository ID of `myrepo`. |
| `scope=myorg` | `400 bad_request`: organization scopes are rejected |

Four limits produce that token, and each one can only reduce what the previous one allows:

1. **The GitHub App.** Its permissions, as accepted on the installation, and the repositories it is installed on. GitHub refuses any token beyond them: the caller receives `502 upstream_error`, and the log line at `trace_id` names the missing permission or repository.
2. **The trust policy.** Its `permissions` are the most a matching workload can obtain. When no policy matches the workload, the exchange is refused with `403` before a token is minted for the caller.
3. **The caller's request.** The optional `permissions` narrow the token below the policy, as [Requesting less privilege]({{< relref "/reference/api#requesting-less-privilege" >}}) describes. A request above the policy is refused with `400 bad_request` before a token is minted for the caller.
4. **One repository.** The `scope` names exactly one repository (`org/repo`). github-sts resolves it to its immutable repository ID and mints with `repository_ids` holding that ID alone, so GitHub binds the token to that repository even when the App is installed on all repositories.

Organization scopes are rejected today. Organization-wide grants may come later, and only behind mandatory enterprise policy: see [Organization-level scope]({{< relref "/concepts/trust-policies#organization-level-scope" >}}).

github-sts also mints tokens for its own reads and never returns them: `metadata: read` on the requested repository to resolve its ID, `contents: read` on the repository that holds the policy, and, while `metrics.rate_limit_poll_enabled` is on (the default), `metadata: read` across the installation to read its rate limit.

### 3. Audience binding

Every trust policy must declare an `audience`, and every OIDC token must carry that audience. This prevents cross-RP token reuse: a token minted for another service cannot be redeemed at github-sts.

### 4. Replay prevention

Every OIDC token's `jti` is tracked. If the same `jti` appears twice within the replay window, the second request is rejected. In multi-replica deployments, use Redis to share the JTI cache across instances.

### 5. Explicit subject scoping

Trust policies match the workload identity through `subject` or `subject_pattern` against the OIDC `sub` claim. Prefer an exact `subject` (repository and ref) so the policy's scope is explicit. A broad `subject_pattern` matches any subject, so keep it as narrow as possible.

## Trust boundaries

```
┌─────────────────────────────────────────────────────────┐
│  Workload (CI runner, cloud function, etc.)             │
│  - Holds an OIDC token                                  │
│  - Untrusted: any workload can present any token        │
└──────────────┬──────────────────────────────────────────┘
               │ OIDC JWT (Bearer token)
               ▼
┌─────────────────────────────────────────────────────────┐
│  github-sts                                             │
│  - Validates OIDC signature, expiry, claims             │
│  - Loads and evaluates trust policy                     │
│  - Mints scoped installation token                      │
│  - Trusted: the STS is the policy enforcement point     │
└──────────────┬──────────────────────────────────────────┘
               │ Installation token
               ▼
┌─────────────────────────────────────────────────────────┐
│  GitHub API                                             │
│  - Accepts installation tokens                          │
│  - Trusted: token is cryptographically bound to the App │
└─────────────────────────────────────────────────────────┘
```

## Threat model

### Threats mitigated

| Threat | Mitigation |
|---|---|
| **Token replay** | JTI cache (memory or Redis) rejects duplicate `jti` values |
| **Cross-RP token reuse** | Mandatory `audience` field in every policy + optional `oidc.required_audience` server-wide check |
| **OIDC token forgery** | JWKS validation verifies token signature against the issuer's public keys |
| **Expired token acceptance** | JWT expiry (`exp`) and issued-at (`iat`) are required and validated; `nbf` is checked when present |
| **Issuer spoofing** | `kid` must match a key from the discovered JWKS; JWKS host must be the issuer host or in `trusted_jwks_hosts` |
| **Privilege escalation** | Each token is capped by the App, then the trust policy, then the request, and covers one repository; no matching policy means no token ([How a token is scoped](#how-a-token-is-scoped)) |
| **Secret exfiltration** | No long-lived secrets stored; private keys mounted read-only from secret stores, or kept in a key vault with a signer so that the process never holds them |
| **Denial of service** | Per-IP rate limiting, bounded request body sizes, and a JWKS cache capped at 100 entries |

### Threats not mitigated

| Threat | Reason | Recommended control |
|---|---|---|
| **GitHub App private key compromise** | If the private key is leaked, an attacker can mint arbitrary tokens | Keep the key in a key vault with a signer, so it cannot leak from github-sts; rotate keys; monitor `githubsts_github_tokens_issued_total` for anomalies |
| **Network eavesdropping** | github-sts listens on plain HTTP unless native TLS is enabled | Terminate TLS at ingress/Gateway, or enable native TLS/mTLS for standalone or Gateway→backend re-encryption |
| **OIDC issuer compromise** | If the issuer is compromised, it can mint valid tokens | Use `allowed_issuers` restrictively; monitor `githubsts_oidc_validation_errors_total` |
| **Redis compromise (JTI backend)** | An attacker with Redis access can clear the JTI cache | Use Redis ACLs, TLS, and network policies |

## Secure deployment checklist

- [ ] `oidc.allowed_issuers` is set to explicit issuer URLs
- [ ] `oidc.required_audience` is set to a deployment-specific value
- [ ] `jti.backend` is `redis` for multi-replica deployments
- [ ] GitHub App private keys are kept in a key vault with a signer, or mounted from a secret store, never baked into images
- [ ] `/health` and `/ready` are wired to liveness/readiness probes
- [ ] `/metrics` is scraped by Prometheus
- [ ] Audit log is forwarded to SIEM
- [ ] TLS terminates at ingress/Gateway, or native TLS/mTLS is enabled for standalone deployments
- [ ] Rate limits are configured

## Logging and audit

Every token exchange produces a structured audit log entry containing:

- `trace_id`: correlates the response error code to the server-side reason
- `issuer`, `subject`: the OIDC token claims
- `scope`, `app`, `identity`: the exchange parameters
- `jti`: the token's JWT ID
- `result`: `success`, `policy_denied`, `oidc_invalid`, etc.
- `error_reason`: the reason for a rejected exchange
- `duration_ms`: exchange latency
- `user_agent`, `remote_ip`: request metadata
- `policy_repository`, `policy_path`: the file that governed this exchange
- `policy_blob_sha`: git's object hash of the exact policy bytes evaluated
- `policy_source`: `centralized` (org policy repo) or `repository` (requesting repo)
- `installation_permissions`: what the GitHub App installation holds on the org
- `policy_permissions`: the trust policy's ceiling, recorded as soon as the policy is known to be well-formed
- `requested_permissions`: the caller's narrowing request, absent when the caller did not narrow
- `granted_permissions`: what GitHub actually attached to the token, absent when no token was minted

### Policy provenance

`bundle_digest` has always named which Rego bundle gated a decision. The YAML trust policy is the other half of that decision, and the half that names the permissions, so it is fingerprinted the same way:

```text
policy_repository=myorg/.github-private
policy_path=.github/sts/default/ci.sts.yaml
policy_blob_sha=58970eea7611182acab5675ba8f56451ca607cda
policy_source=centralized
```

`policy_blob_sha` is git's own object hash of the bytes that were parsed, computed locally from the fetched content, so recording it costs no additional GitHub API call. It is verifiable offline against a clone:

```bash
# does the log match what is in the repo today?
git hash-object .github/sts/default/ci.sts.yaml

# which commits introduced these exact bytes?
git log --find-object=58970eea7611182acab5675ba8f56451ca607cda
```

Content addressing is deliberate. A blob hash survives force-pushes and rebases, and two commits carrying identical policy bytes are the same policy as far as an audit is concerned. The commit is still reachable, lazily, through `--find-object`. The hash is SHA-1 because git is SHA-1: the goal is to match git's identity, and the value is a record of what was evaluated, never an input to an authorization decision.

`policy_source` records which side won resolution. This is not cosmetic. Under [`repo_first` resolution]({{< relref "/concepts/trust-policies#policy-resolution" >}}) a repository owner can override the centralized org policy, and the audit trail is the only place that difference remains visible after the fact.

### The privilege chain

Those four fields form a descending chain, each bounded by the one above it:

```text
level=INFO msg=audit trace_id=… scope=myorg/myrepo app=default identity=ci result=success
  installation_permissions=administration:write,contents:write,issues:write,metadata:read
  policy_permissions=contents:write,issues:write
  requested_permissions=contents:read
  granted_permissions=contents:read,metadata:read
```

Each level answers a question the others cannot:

| Field | Question it answers | Who narrowed it |
|---|---|---|
| `installation_permissions` | How much can this broker do to this org at all? | The org admin, when installing the App |
| `policy_permissions` | How much is this identity ever allowed? | The trust policy author |
| `requested_permissions` | What did this caller intend to use? | The workload, per request |
| `granted_permissions` | What can this token actually do? | GitHub, when minting |

Read together they separate two very different findings. A gap between `requested` and `granted` means narrowing is not being honoured upstream and is a defect. A gap between `installation_permissions` and `policy_permissions` means the App is provisioned beyond anything any policy uses -- not a defect in the exchange, but standing privilege that a compromise of the broker's private key would hand to an attacker. The example above shows an App holding `administration: write` that no policy asks for.

`installation_permissions` is the installation's accepted grant, not the App's registered permissions. The two differ whenever the App declares a permission the org admin has not yet accepted; the accepted set is the one that governs. It is absent, rather than empty, when the installation cache expired between minting and logging: "unknown ceiling" and "no ceiling" are opposite conclusions.

In the JSON audit file these are objects; in the slog stream they are sorted `name:level,…` strings, which a log aggregator can group and filter on.

The `trace_id` is returned in the JSON error response so clients can correlate their rejection to the server-side log. The `error` and `code` fields in the response are deliberately generic; the full reason is only in the logs.
