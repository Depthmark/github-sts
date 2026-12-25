---
title: End-to-End GitHub Actions on Kubernetes
description: "Complete supported workflow: install Helm chart, configure github-sts, create a trust policy, use the Action, exchange a token, and verify."
weight: 3
translationKey: end-to-end-github-actions-on-kubernetes
---

This guide walks through a complete deployment: Helm install, trust policy creation, GitHub Action integration, token exchange, and verification.

## Overview

You will:

1. Install github-sts on Kubernetes via Helm
2. Configure a trust policy for your workflow
3. Run a workflow that uses the github-sts-action
4. Exchange an OIDC token for a scoped GitHub installation token
5. Verify audit logs and metrics

## 1. Install github-sts

```bash
kubectl create namespace github-sts

kubectl create secret generic github-sts-default-app \
  --namespace github-sts \
  --from-file=github-app-private-key=./default-app.private-key.pem

helm install github-sts oci://ghcr.io/depthmark/charts/github-sts \
  --namespace github-sts \
  --version {{< version >}} \
  --set-string github.apps.default.appId=123456 \
  --set github.apps.default.existingSecret=github-sts-default-app \
  --set oidc.requiredAudience=https://sts.example.com \
  --set 'oidc.allowedIssuers[0]=https://token.actions.githubusercontent.com'
```

The private key stays in the Secret, which the chart mounts read-only. GitHub-hosted runners must reach the server over HTTPS: [Networking]({{< relref "/integrations/helm-chart/networking" >}}) shows how to publish `/sts/` alone.

Verify:

```bash
kubectl get pods -n github-sts
kubectl logs -n github-sts deploy/github-sts
```

## 2. Create a trust policy

In your target repository, create `.github/sts/default/ci.sts.yaml`:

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
  pull_requests: write
```

Replace the example IDs with the ones of your repository, so that a renamed or transferred repository cannot reuse this policy. [Getting the immutable owner and repository IDs]({{< relref "/oidc-issuers/github-actions#getting-the-immutable-owner-and-repository-ids" >}}) gives the command. Then commit and push.

## 3. Configure the workflow

Create `.github/workflows/deploy.yml`:

```yaml
name: Deploy
on:
  push:
    branches: [main]

jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - uses: Depthmark/github-sts-action@v{{< action "version" >}}
        id: sts
        with:
          sts-url: https://sts.example.com
          audience: https://sts.example.com
          scope: ${{ github.repository }}
          identity: ci

      - name: Verify the exchange
        run: |
          # token is registered as a secret, so it prints as *** in the log.
          # Testing that it is non-empty still works.
          test -n "${{ steps.sts.outputs.token }}" && echo "Token received"

      - name: Use the token
        run: |
          gh repo view ${{ github.repository }} --json name
        env:
          GH_TOKEN: ${{ steps.sts.outputs.token }}
```

## 4. Run the workflow

Push to the `main` branch. The workflow will:

1. Request an OIDC token with audience `https://sts.example.com`
2. Send it to github-sts's `/sts/exchange` endpoint
3. Receive a scoped installation token
4. Use it to access the repository

## 5. Verify

### Check the action output

The job summary shows the token's scope, identity, app, and permissions. The `token` output holds the token itself, masked in the log.

### Check server audit logs

```bash
kubectl logs -n github-sts -l app.kubernetes.io/name=github-sts --tail=-1 | grep '"result":"success"'
```

Expected fields:
- `"result":"success"`
- `"issuer":"https://token.actions.githubusercontent.com"`
- `"identity":"ci"`

### Check metrics

The chart publishes only `/sts/` outside the cluster, so read the metrics through a port-forward. Each pod counts its own exchanges: with two replicas, repeat on the other pod when the first shows none.

```bash
kubectl port-forward -n github-sts svc/github-sts 8080:8080 &

# Successful exchange
curl -s http://localhost:8080/metrics | grep githubsts_token_exchanges_total | grep 'result="success"'

# Token issued
curl -s http://localhost:8080/metrics | grep githubsts_github_tokens_issued_total

# No line means no refused OIDC token
curl -s http://localhost:8080/metrics | grep githubsts_oidc_validation_errors_total
```

### Verify token revocation

The action revokes the token when the job ends, whether it succeeds or fails. Its post step logs:

```text
Token revoked successfully.
```

If the revocation fails, the token expires on its own after one hour.

## Failure scenarios to test

### 1. Missing audience

Remove `audience:` from the trust policy. The policy is refused, and the exchange returns `403` with `trust_policy_invalid`.

### 2. Wrong audience

Keep `audience:` in the policy but request a different audience in the workflow. The exchange returns `403` with `audience_mismatch`.

### 3. Wrong branch

Change the workflow to trigger on a branch other than `main`. The exchange should fail with `policy_denied` because `ref` doesn't match.

### 4. Wrong identity

Change `identity: ci` to `identity: unknown`. The exchange should fail with `policy_not_found`.

## Troubleshooting

See [Troubleshooting]({{< relref "/operations/troubleshooting" >}}) for the complete diagnostic guide.

## Next

- [Compatibility]({{< relref "/integrations/compatibility" >}}): deprecation windows and known incompatibilities
- [Action inputs and outputs]({{< relref "/integrations/github-action/reference" >}}): every input and output, with defaults and validation rules
- [Values Reference]({{< relref "/integrations/helm-chart/values" >}}): every chart value, with defaults
