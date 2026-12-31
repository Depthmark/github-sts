---
title: API Reference
description: HTTP endpoints, methods, parameters, responses, error codes, health checks, and Go client examples.
weight: 1
translationKey: api
---

## Token Exchange

### `GET /sts/exchange`

Exchange an OIDC bearer token for a scoped GitHub installation token.

| Parameter | Required | Description |
|---|---|---|
| `scope` | Yes | Exact current canonical `org/repo` target. Organization-level scopes are rejected. |
| `identity` | Yes | Policy selector, maps to `{base_path}/{app}/{identity}.sts.yaml`. Up to 100 letters, digits, `.`, `_`, `-` and `/`. An empty, `.` or `..` path segment returns `400 bad_request`. |
| `app` | No | App name (defaults to single configured app) |
| `permission` | No | Repeatable `name:level` pair narrowing the token below what the trust policy allows. Omit to receive everything the policy grants. |

```bash
curl -H "Authorization: Bearer $OIDC_TOKEN" \
  "http://localhost:8080/sts/exchange?scope=myorg/myrepo&app=default&identity=ci"
```

### `POST /sts/exchange`

Same endpoint, JSON body variant. The `permissions` object is the body form of the `permission` query parameter.

```bash
curl -X POST -H "Authorization: Bearer $OIDC_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"scope":"myorg/myrepo","app":"default","identity":"ci"}' \
  http://localhost:8080/sts/exchange
```

### Requesting less privilege

The trust policy is a ceiling, not a fixed grant. A caller may ask for a subset of the policy's permissions, or for a lower level than the policy allows, and receive a token limited to exactly that. This lets one policy serve a read-only job and a job that writes, instead of forcing either a second policy or an over-privileged token. The GitHub App's own permissions cap the policy in turn, and every token covers the one repository in `scope`: see [How a token is scoped]({{< relref "/concepts/security-model#how-a-token-is-scoped" >}}).

```bash
# policy grants contents:write and issues:write.
# this job only reads, so it asks for only that.
curl -X POST -H "Authorization: Bearer $OIDC_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"scope":"myorg/myrepo","app":"default","identity":"ci","permissions":{"contents":"read"}}' \
  http://localhost:8080/sts/exchange

# the same request over GET
curl -H "Authorization: Bearer $OIDC_TOKEN" \
  "http://localhost:8080/sts/exchange?scope=myorg/myrepo&app=default&identity=ci&permission=contents:read"
```

Narrowing can only ever reduce privilege, so it needs no opt-in in the trust policy. Every entry must already be granted by the policy at the same level or higher. Anything else is an escalation attempt and returns `400 bad_request` before any token is minted:

| Policy grants | Request | Result |
|---|---|---|
| `contents: write` | `contents: read` | Token carries `contents: read` |
| `contents: write` | `contents: write` | Token carries `contents: write` |
| `contents: write`, `issues: write` | `contents: read` | Token carries `contents: read` only; `issues` is dropped |
| `contents: write` | `packages: write` | `400` -- not granted by the policy |
| `contents: write` | `contents: admin` | `400` -- above the policy ceiling |
| `contents: write` | `{}` (empty object) | `400` -- omit the field instead |

Omitting the field entirely keeps the previous behaviour: the token receives everything the policy grants.

The error body is deliberately generic and names no permission, so a caller that cannot read the trust policy cannot map it out by probing. Operators get the full reason from the audit log via `trace_id`.

### Response

**Success (200):**

```json
{
  "token": "ghs_xxxxxxxxxxxxxxxxxxxx",
  "expires_in": 3600,
  "scope": "myorg/myrepo",
  "app": "default",
  "identity": "ci",
  "permissions": {
    "contents": "read",
    "pull_requests": "write",
    "metadata": "read"
  }
}
```

The returned `ghs_…` token is a standard GitHub App installation token.

`expires_in` is the token's remaining lifetime in whole seconds, the field OAuth 2.0 Token
Exchange (RFC 8693) defines for this purpose. The server derives it from the expiry GitHub
returned with the token and measures it when it writes the response, so read it instead of
hardcoding GitHub's current one-hour lifetime. Refresh before the value reaches zero: the token
stops working when it does.

The field is absent when GitHub returned no usable expiry. The token still works, so fall back to
your own refresh interval rather than treating the absence as an error.

`permissions` reports the grant GitHub actually attached to the token, read back from GitHub's create-token response. It is not the trust policy's ceiling and not the request. It can legitimately differ from both: GitHub adds `metadata: read` to every installation token, and a narrowed request reports the narrowed set. To learn what an identity is allowed to ask for, read its trust policy rather than this field.

### Error responses

Error responses share this shape:

```json
{
  "error": "forbidden",
  "code": "policy_denied",
  "trace_id": "abc-123",
  "help": {
    "en": "A valid trust policy did not match this workload: its subject, a claim_pattern, the source repository or the target repository differs. Compare the policy with your token's claims, and give the trace_id to your github-sts operator for the exact mismatch."
  }
}
```

`error` is deliberately generic so attackers can't probe the validator. Use the `code` field (the machine-readable error code) to branch in your client logic, and `trace_id` to correlate with server/audit logs (the log line carries the full reason). `help` tells a person what to do about `code`, in English unless the request asks for French: see [Help in English or French](#help-language).

| Status | `code` | What to fix |
|---|---|---|
| `400` | `bad_request` | Missing/invalid query params, malformed/non-canonical target scope, unsupported organization scope, invalid JSON body, or requested permissions the trust policy does not allow. |
| `403` | `oidc_invalid` | OIDC token rejected (missing/expired, bad signature, unknown `iss`, missing `kid`, malformed). Refresh or re-mint the token; verify `allowed_issuers`. |
| `403` | `github_identity_invalid` | GitHub.com source identity is missing immutable ID claims, has contradictory repository claims, or uses a legacy `sub` while immutable subjects are required. Check repository OIDC settings and the audit reason at `trace_id`. |
| `403` | `audience_mismatch` | Token's `aud` does not match the policy's `audience:`. Pass the right value to `core.getIDToken(<audience>)` or update the policy. |
| `403` | `app_unknown` | `?app=` does not match a configured app. Check spelling or omit when only one app is configured. |
| `403` | `issuer_not_enabled` | The token's issuer is declared in `oidc.github_issuers`, and the requested App is not in its `apps` list. Add the App there or request an App it lists. |
| `403` | `policy_not_found` | No `.sts.yaml` for this `scope/app/identity`. Verify the file path: `{base_path}/{app}/{identity}.sts.yaml` in the target (or org policy) repo. |
| `403` | `trust_policy_invalid` | The loaded policy is malformed, lacks a workload selector or required GitHub ID binding, or otherwise violates the policy contract. Fix the target policy; details are in the audit log. |
| `403` | `policy_denied` | A valid policy did not match the workload or exact immutable source-to-target relationship. Check the audit log line at `trace_id` for the precise mismatch. |
| `403` | `org_policy_denied` | Enterprise policy was evaluated and denied the exchange after the YAML policy allowed it. Check audit `bundle_decisions` for bundle, package, rule, exception, and reason details. |
| `405` | `method_not_allowed` | The endpoint does not accept this method. The `Allow` header names the methods it does: `GET, POST` for `/sts/exchange`, `POST` for `/sts/v1/trust-policy/validate`, and `GET, HEAD` for `/sts/v1/trust-policy.json`. |
| `409` | `replay_detected` | The OIDC token already got its answer, a GitHub token or a refusal. Fix the cause of a refusal, then obtain a fresh OIDC token. |
| `503` | `oidc_unavailable` | The server could not fetch the keys of the token's issuer, so it never judged the token. Retry after `Retry-After` seconds with the same token. If it persists, check the server's route to the issuer's discovery and `jwks_uri` endpoints. |
| `503` | `bundle_stale` | A configured bundle is older than `max_staleness` and uses fail-closed behavior. Restore bundle pull/verification or raise `max_staleness` intentionally. |
| `503` | `bundle_unavailable` | Required mode could not prove that the mandatory baseline participated. Restore the global baseline and retry. |
| `503` | `bundle_evaluation_failed` | Bundle evaluation faulted, such as a timeout, strict built-in error, or malformed decision result. Inspect the server log at `trace_id`. |
| `500` | `internal_error` | Server-side problem (cache backend, app misconfig). Check server logs at `trace_id`. |
| `502` | `upstream_error` | Policy fetch or GitHub token mint failed. Check server logs at `trace_id`. |

A `502` carries `Retry-After` in seconds when GitHub rate limited the App, answered with a 5xx, or did not answer in time: wait that long, then retry. After a rate limit, the value is GitHub's own reset time, capped at one hour; after a 5xx or a timeout, it is 10 seconds. A `502` without `Retry-After` will not succeed on retry until an operator fixes the cause.

Request a fresh OIDC token after any `4xx`, and send the same one again only after a `5xx`. A token buys one final answer, so repeating a refused token costs the App no GitHub quota:

| Answer | The same OIDC token afterwards |
|---|---|
| Success, `app_unknown`, `issuer_not_enabled`, `policy_not_found`, `trust_policy_invalid`, `audience_mismatch`, `policy_denied` or `org_policy_denied` | Used up. A second use gets `409 replay_detected` without a call to GitHub, whatever `scope`, `app` or `identity` it asks for. |
| `bad_request` | Used up when the target scope is not canonical or a requested permission exceeds the trust policy. Any other malformed request is refused before the server reads the token, and leaves it usable. |
| `oidc_invalid`, `github_identity_invalid`, or `audience_mismatch` against the server's `required_audience` | Refused again with the same `code`, without a call to GitHub. |
| `method_not_allowed` | Still usable: the server never read the token. |
| Any `5xx` | Still usable: the server judges the token again. |

Give your client a timeout above 25 seconds. That is when the server ends an exchange that a slow dependency holds up: it stops calling GitHub, records the failure in the audit log and answers with a `5xx`, so the same OIDC token still works.

The server finishes an exchange even when the caller disconnects first, so hanging up does not give the token back. A caller that timed out can get `409 replay_detected` when it sends the same token again: request a fresh one.

Bundle-related audit events always include `bundle_enforcement`. Once the bundle
path is reached, `bundle_digest` and `org_decision.applicable` /
`org_decision.evaluated` record participation; completed evaluations add
`bundle_decisions`. This distinguishes `org_policy_denied` from dependency and
evaluation failures.

### Help in English or French {#help-language}

Read what to fix in French, or in both languages, by sending `Accept-Language` with the request:

```bash
curl -H "Authorization: Bearer $OIDC_TOKEN" \
  -H "Accept-Language: en, fr" \
  "https://sts.example.com/sts/exchange?scope=myorg/myrepo&app=default&identity=ci"
```

```json
{
  "error": "forbidden",
  "code": "audience_mismatch",
  "trace_id": "abc-123",
  "help": {
    "en": "The token's audience does not match the trust policy. Request the token with the policy's audience value, for example core.getIDToken('<audience>') in GitHub Actions.",
    "fr": "L'audience du jeton ne correspond pas à la politique de confiance. Demandez le jeton avec la valeur audience de la politique, par exemple core.getIDToken('<audience>') dans GitHub Actions."
  }
}
```

The language with the highest weight wins, and a region such as `fr-CA` counts as its language. When English and French share the highest weight, `help` carries both:

| `Accept-Language` | `help` carries | `Content-Language` |
|---|---|---|
| Absent, `*`, or only unsupported languages such as `de` | `en` | `en` |
| `fr` or `fr-CA` | `fr` | `fr` |
| `en, fr` | `en` and `fr` | `en, fr` |
| `fr, en;q=0.9` | `fr` | `fr` |

Every response that carries `help` also sends `Vary: Accept-Language`. The help text is fixed for each `code`: it never quotes your token, your request or a trust policy, so it reveals nothing `code` does not, and the exact reason stays in the audit log at `trace_id`. `error`, `code` and `trace_id` keep the same values in every language, so branch on `code`, never on `help`.

## Trust Policy Validation

### `POST /sts/v1/trust-policy/validate`

Validate and lint `.github/sts/{app}/{identity}.sts.yaml` content for editor tooling such as VS Code. This endpoint validates the YAML trust-policy contract only. It does not evaluate enterprise Rego bundles and never returns exception inventory.

The endpoint takes no credential, so it refuses a policy over 32 KB, or with a mapping of more than 100 keys, and refuses YAML aliases, explicit tags and merge keys, before it decodes it: one request cannot hold the CPU of the broker or exhaust its memory. With `rate_limit.enabled`, its requests and those to `/sts/exchange` share one budget per IP address, and a request over the budget gets a `429`.

Send raw YAML:

```bash
curl -X POST http://localhost:8080/sts/v1/trust-policy/validate \
  -H "Content-Type: application/x-yaml" \
  --data-binary @.github/sts/default/ci.sts.yaml
```

Or send JSON:

```bash
curl -X POST http://localhost:8080/sts/v1/trust-policy/validate \
  -H "Content-Type: application/json" \
  -d '{"content":"issuer: https://issuer.example.com\nsubject: workload-1\naudience: https://sts.example.com\npermissions:\n  contents: read\n"}'
```

Successful validation returns `200` with `valid: true` and canonical formatted YAML:

```json
{
  "valid": true,
  "diagnostics": [],
  "formatted": "issuer: https://issuer.example.com\nsubject: workload-1\naudience: https://sts.example.com\npermissions:\n    contents: read\n"
}
```

Invalid policy content returns `422` with diagnostics:

```json
{
  "valid": false,
  "diagnostics": [
    {
      "severity": "error",
      "code": "subject_conflict",
      "message": "subject and subject_pattern are mutually exclusive",
      "path": "$.subject_pattern",
      "line": 3,
      "column": 1,
      "help": {
        "en": "subject and subject_pattern cannot both be set. Keep subject for an exact match, or subject_pattern for a regular expression."
      }
    }
  ]
}
```

Diagnostic severities are `error` or `warning`. Errors include YAML parse errors, unknown fields, selector conflicts, unsupported `repositories`, invalid immutable IDs, and the same trust-policy validation errors enforced by the exchange path.

`message` states the specific finding in English. `help` says what to do about the diagnostic's `code`, in the languages `Accept-Language` picks, by the rules in [Help in English or French](#help-language).

### `GET /sts/v1/trust-policy.json`

Return the JSON Schema file from the loaded bundle at `/data/sts/v1/trust-policy.json`. The broker republishes those bytes without interpreting them, so this endpoint reflects whatever schema the operator's own Rego bundle ships. It depends on an enabled bundle that carries the schema document and returns `503` if the bundle integration is disabled or the schema file is missing. `HEAD` returns the same status and headers without the body, so an editor can check the `ETag` without downloading the schema.

Most users do not need this endpoint. The project's own trust policy schema is published as a static file that needs no broker and no authentication: see [Trust Policy Schema]({{< relref "/reference/policy-schema" >}}). Use this endpoint when a deployment has customised the schema in its bundle and editors should follow that customised version.

## Token Revocation

Tokens issued by github-sts are standard GitHub App installation tokens and can be revoked directly via the GitHub API:

```bash
curl -X DELETE https://api.github.com/installation/token \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -H "Accept: application/vnd.github+json"
# 204 = revoked, 401/404 = already expired
```

Or via the Go client:

```go
err := client.RevokeToken(ctx, token, "https://api.github.com")
```

When you use the `github-sts-action`, the token is revoked automatically at the end of the job. See [Job Lifecycle]({{< relref "/integrations/github-action/job-lifecycle" >}}) for details.

## Health & Readiness

| Endpoint | Method | Success | Failure |
|---|---|---|---|
| `/health` | `GET` | `200` with liveness, security posture, and configured bundle state | `401` when health authentication is configured and the Bearer token is missing or incorrect |
| `/ready` | `GET` | `200` `{"ready":true}` | `503` `{"ready":false}` |
| `/metrics` | `GET` | Prometheus text format | `401` when metrics authentication is configured and the Bearer token is missing or incorrect |

`/health` is a liveness probe. When authentication is disabled or satisfied,
it returns `200` as long as the process is up.
Set `health.auth_token` or `GITHUBSTS_HEALTH_AUTH_TOKEN` to require an
`Authorization: Bearer <token>` header. A missing or incorrect token returns
`401` with `{"error":"unauthorized"}` and
`WWW-Authenticate: Bearer realm="health"`. When neither setting supplies a
token, `/health` remains unauthenticated. `/ready` stays unauthenticated.

After starting github-sts with `GITHUBSTS_HEALTH_AUTH_TOKEN` set, verify the
behavior from the same host:

```bash
export GITHUBSTS_HEALTH_AUTH_TOKEN="replace-with-the-configured-secret"

curl -o /dev/null -s -w '%{http_code}\n' http://127.0.0.1:8080/health
# 401

curl -o /dev/null -s -w '%{http_code}\n' \
  -H "Authorization: Bearer $GITHUBSTS_HEALTH_AUTH_TOKEN" \
  http://127.0.0.1:8080/health
# 200
```

Use HTTPS whenever the Bearer token crosses a network. The loopback example
uses HTTP only for local verification.

Its `security` object reports `require_immutable_subject_claims`,
`bundle_enforcement`, and `yaml_only_authorization_possible`.
`require_immutable_subject_claims` describes the default GitHub.com issuer. When
`oidc.github_issuers` is set, `github_issuers` lists each declared issuer with
its `instance` and its own `require_immutable_subject_claims`, which is always
`true`. It leaves out the Apps, because `/health` can be unauthenticated.
`yaml_only_authorization_possible` is always `false` in required mode. In
optional mode, it is `true` only when at least one configured App lacks both
global bundle coverage and App-scoped bundle coverage. This field describes a
configuration capability, not the authorization path taken by a specific
exchange.
`/ready` returns `200` with `{"ready":true}` once the server is serving and
`503` with `{"ready":false}` while it is not. Readiness is not gated on GitHub
API reachability; the reachability prober only updates the
`githubsts_github_reachable` metric. Use `/ready` for Kubernetes readiness
probes and load balancer health checks.

When bundles are configured, `/health` includes aggregate bundle state and a
`bundles` array. Per-bundle status includes `name`, `enabled`, `mandatory`,
`digest`, authoritative signed manifest `policy_revision`, `age_seconds`, and optional
`last_pull_error`. Bundle pull failures do not change liveness; exchange-time
behavior follows each bundle's `fail_mode` and required-participation contract.

Completed exchange audit events include `policy_revision` in each
`bundle_decisions[]` entry alongside the exact evaluated digest.

## Go Client Library

```go
import "github.com/depthmark/github-sts/client"

// Direct GitHub App token (requires the App private key)
provider, err := client.NewAppTokenProvider(appID, pemData, "myorg", "https://api.github.com")
if err != nil { /* handle */ }
token, err := provider.Token(ctx)

// STS token exchange (requires an OIDC token and the STS URL)
stsProvider := &client.STSTokenProvider{
    STSURL:     "https://sts.example.com",
    Identity:   "ci",
    Scope:      "myorg/myrepo",
    App:        "default",
    Audience:   "https://sts.example.com",
    SATokenPath: client.DefaultSATokenPath,
}
token, err = stsProvider.Token(ctx)

// Token revocation
err = client.RevokeToken(ctx, token, "https://api.github.com")
```

`NewAppTokenProvider(appID int64, pemData []byte, owner, apiURL string, opts ...Option)` returns `(*AppTokenProvider, error)`; its `Token(ctx context.Context) (string, error)` method mints a token. `STSTokenProvider` is a plain struct with a `Token(ctx)` method (there is no constructor). `client.DefaultSATokenPath` is `/var/run/secrets/tokens/github-sts-token`.

> **Direct App mode is not scoped.** `NewAppTokenProvider` calls GitHub with the App's private key and no trust policy, so its token carries every permission the installation holds, on every repository the App is installed on. Use `STSTokenProvider` for a token limited to one repository and the trust policy's permissions.

When github-sts refuses the exchange, `STSTokenProvider.Token` returns a `*client.ExchangeError`. Branch on its `Code` and hand its `TraceID` to an operator, who finds the full reason in the server log. It carries only what the [error response](#error-responses) already holds, so it exposes nothing more to the caller.

```go
token, err := stsProvider.Token(ctx)
var exchangeErr *client.ExchangeError
if errors.As(err, &exchangeErr) && exchangeErr.Code == "replay_detected" {
    // The service account token was already used: wait for a fresh one.
}
```

`ExchangeError.Help` holds the response's `help` object, keyed by language. Set `AcceptLanguage` on the provider to read it in French or in both languages; the value is sent as the `Accept-Language` header, by the rules in [Help in English or French](#help-language):

```go
stsProvider.AcceptLanguage = "en, fr"
if _, err := stsProvider.Token(ctx); errors.As(err, &exchangeErr) {
    log.Printf("%v\n%s\n%s", err, exchangeErr.Help["en"], exchangeErr.Help["fr"])
}
```

The client lives at [`client/`](https://github.com/Depthmark/github-sts/tree/main/client) and is importable as `github.com/depthmark/github-sts/client`.
