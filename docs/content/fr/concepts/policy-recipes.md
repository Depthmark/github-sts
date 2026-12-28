---
title: Recettes de politiques
description: Modèles de politiques de confiance à copier-coller pour la correspondance exacte de dépôt, les restrictions de workflow, les politiques inter-dépôts et d'organisation.
weight: 4
translationKey: policy-recipes
translationStatus: pending-review
---

Modèles de politiques de confiance prêts à l'emploi pour les scénarios courants. Remplacez les valeurs d'exemple par les vôtres.

Une politique GitHub Actions désigne ses dépôts par leur identifiant numérique, dans `github` et dans le sujet, afin qu'un dépôt renommé ou transféré ne puisse pas la réutiliser. Par défaut, github-sts refuse un jeton dont le sujet ne contient pas d'identifiants. Pour trouver les vôtres, consultez [Obtenir les identifiants immuables du propriétaire et du dépôt]({{< relref "/oidc-issuers/github-actions#getting-the-immutable-owner-and-repository-ids" >}}).

## Dépôt exact, branche exacte

Le plus sûr : un seul workflow depuis une branche spécifique.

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

## Restriction par workflow

Restreindre à un fichier de workflow spécifique, quelle que soit la branche.

```yaml
issuer: https://token.actions.githubusercontent.com
subject_pattern: "repo:myorg@123456/myrepo@456789:.*"
audience: https://sts.example.com
claim_pattern:
  job_workflow_ref: "myorg/myrepo/.github/workflows/deploy\\.yml@.*"
github:
  sources:
    - owner_id: "123456"
      repository_id: "456789"
  target:
    owner_id: "123456"
    repository_id: "456789"
permissions:
  deployments: write
  statuses: write
```

## Politique d'organisation (centralisée)

Placée dans `myorg/.github/.github/sts/default/release-bot.sts.yaml`, cette politique permet aux workflows du dépôt `release` d'obtenir un accès en écriture. Une politique centralisée couvre le seul dépôt de `github.target`, et non l'organisation entière.

```yaml
issuer: https://token.actions.githubusercontent.com
subject_pattern: "repo:myorg@123456/release@456789:.*"
audience: https://sts.example.com
github:
  sources:
    - owner_id: "123456"
      repository_id: "456789"
  target:
    owner_id: "123456"
    repository_id: "456789"
permissions:
  contents: write
  pull_requests: write
```

## Identité de charge de travail Azure

Pour les charges de travail Azure utilisant Entra ID.

```yaml
issuer: https://login.microsoftonline.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/v2.0
subject_pattern: "[a-f0-9-]+"
audience: https://sts.example.com
claim_pattern:
  azp: "your-azure-app-client-id"
permissions:
  contents: read
```

## Restriction par environnement

Uniquement les jetons provenant d'un environnement GitHub spécifique.

```yaml
issuer: https://token.actions.githubusercontent.com
subject: repo:myorg@123456/myrepo@456789:environment:production
audience: https://sts.example.com
claim_pattern:
  repository_owner: "^myorg$"
github:
  sources:
    - owner_id: "123456"
      repository_id: "456789"
  target:
    owner_id: "123456"
    repository_id: "456789"
permissions:
  deployments: write
  contents: read
```

## Workflows de pull request (lecture seule)

Modèle sûr pour les workflows de PR qui nécessitent un accès en lecture. GitHub termine le sujet par `pull_request`, sauf si le job utilise un environnement.

```yaml
issuer: https://token.actions.githubusercontent.com
subject: repo:myorg@123456/myrepo@456789:pull_request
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
  pull_requests: read
  metadata: read
```

## Restreindre à un sujet sans référence fixe

Le champ `immutable_subject` ne fait pas partie du schéma : github-sts refuse une politique qui le contient, comme tout autre champ inconnu. Pour restreindre une politique à une seule branche, placez la valeur exacte dans `subject`. Pour faire correspondre une plage, utilisez `subject_pattern`.

**Exact :**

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
```

**Regex :**

```yaml
issuer: https://token.actions.githubusercontent.com
subject_pattern: "repo:myorg@123456/myrepo@456789:.*"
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

> **Remarque :** Le champ `audience` est obligatoire. Ajoutez-le à toute politique écrite pour une version antérieure.
