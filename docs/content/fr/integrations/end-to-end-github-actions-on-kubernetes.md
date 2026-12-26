---
title: De bout en bout GitHub Actions sur Kubernetes
description: "Procédure complète prise en charge : installer le chart Helm, configurer github-sts, créer une politique de confiance, utiliser l'Action, échanger un jeton et vérifier."
weight: 3
translationKey: end-to-end-github-actions-on-kubernetes
translationStatus: pending-review
---

Ce guide présente un déploiement complet : installation Helm, création de politique de confiance, intégration de la GitHub Action, échange de jeton et vérification.

## Vue d'ensemble

Vous allez :

1. Installer github-sts sur Kubernetes via Helm
2. Configurer une politique de confiance pour votre workflow
3. Exécuter un workflow qui utilise github-sts-action
4. Échanger un jeton OIDC contre un jeton d'installation GitHub à portée limitée
5. Vérifier les journaux d'audit et les métriques

## 1. Installer github-sts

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

La clé privée reste dans le Secret, que le chart monte en lecture seule. Les runners hébergés par GitHub doivent joindre le serveur en HTTPS : [Réseau]({{< relref "/integrations/helm-chart/networking" >}}) montre comment ne publier que `/sts/`.

Vérifiez :

```bash
kubectl get pods -n github-sts
kubectl logs -n github-sts deploy/github-sts
```

## 2. Créer une politique de confiance

Dans votre dépôt cible, créez `.github/sts/default/ci.sts.yaml` :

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

Remplacez les identifiants d'exemple par ceux de votre dépôt, afin qu'un dépôt renommé ou transféré ne puisse pas réutiliser cette politique. La section [Obtenir les identifiants immuables du propriétaire et du dépôt]({{< relref "/oidc-issuers/github-actions#getting-the-immutable-owner-and-repository-ids" >}}) donne la commande. Validez ensuite et poussez.

## 3. Configurer le workflow

Créez `.github/workflows/deploy.yml` :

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
          # token est enregistré comme secret : il s'affiche *** dans le journal.
          # Tester qu'il est non vide fonctionne malgré tout.
          test -n "${{ steps.sts.outputs.token }}" && echo "Token received"

      - name: Use the token
        run: |
          gh repo view ${{ github.repository }} --json name
        env:
          GH_TOKEN: ${{ steps.sts.outputs.token }}
```

## 4. Exécuter le workflow

Poussez sur la branche `main`. Le workflow va :

1. Demander un jeton OIDC avec l'audience `https://sts.example.com`
2. L'envoyer au point de terminaison `/sts/exchange` de github-sts
3. Recevoir un jeton d'installation à portée limitée
4. L'utiliser pour accéder au dépôt

## 5. Vérifier

### Vérifier la sortie de l'action

Le résumé du job affiche la portée, l'identité, l'App et les permissions du jeton. La sortie `token` contient le jeton lui-même, masqué dans le journal.

### Vérifier les journaux d'audit du serveur

```bash
kubectl logs -n github-sts -l app.kubernetes.io/name=github-sts --tail=-1 | grep '"result":"success"'
```

Champs attendus :
- `"result":"success"`
- `"issuer":"https://token.actions.githubusercontent.com"`
- `"identity":"ci"`

### Vérifier les métriques

Le chart ne publie que `/sts/` hors du cluster : lisez les métriques par une redirection de port. Chaque pod compte ses propres échanges : avec deux réplicas, recommencez sur l'autre pod si le premier n'en montre aucun.

```bash
kubectl port-forward -n github-sts svc/github-sts 8080:8080 &

# Échange réussi
curl -s http://localhost:8080/metrics | grep githubsts_token_exchanges_total | grep 'result="success"'

# Jeton émis
curl -s http://localhost:8080/metrics | grep githubsts_github_tokens_issued_total

# Aucune ligne signifie aucun jeton OIDC refusé
curl -s http://localhost:8080/metrics | grep githubsts_oidc_validation_errors_total
```

### Vérifier la révocation du jeton

L'action révoque le jeton à la fin du job, qu'il réussisse ou échoue. Son étape post-job journalise :

```text
Token revoked successfully.
```

Si la révocation échoue, le jeton expire de lui-même après une heure.

## Scénarios d'échec à tester

### 1. Audience manquante

Supprimez `audience:` de la politique de confiance. La politique est refusée et l'échange renvoie `403` avec `trust_policy_invalid`.

### 2. Mauvaise audience

Gardez `audience:` dans la politique mais demandez une audience différente dans le workflow. L'échange renvoie `403` avec `audience_mismatch`.

### 3. Mauvaise branche

Modifiez le workflow pour qu'il se déclenche sur une branche autre que `main`. L'échange doit échouer avec `policy_denied` car `ref` ne correspond pas.

### 4. Mauvaise identité

Changez `identity: ci` en `identity: unknown`. L'échange doit échouer avec `policy_not_found`.

## Dépannage

Consultez [Dépannage]({{< relref "/operations/troubleshooting" >}}) pour le guide de diagnostic complet.

## Suivant

- [Compatibilité]({{< relref "/integrations/compatibility" >}}) : fenêtres d'obsolescence et incompatibilités connues
- [Entrées et sorties de l'action]({{< relref "/integrations/github-action/reference" >}}) : chaque entrée et sortie, avec valeurs par défaut et règles de validation
- [Référence des valeurs]({{< relref "/integrations/helm-chart/values" >}}) : chaque valeur du chart, avec ses valeurs par défaut
