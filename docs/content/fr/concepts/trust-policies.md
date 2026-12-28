---
title: Politiques de confiance
description: Comprenez les concepts des politiques de confiance, les définitions de champs et les exemples sécurisés.
weight: 3
translationKey: trust-policies
translationStatus: pending-review
---

Les politiques de confiance sont des fichiers YAML stockés **dans le dépôt cible** qui définissent quelles identités OIDC peuvent demander des jetons et avec quelles autorisations.

**Emplacement :** `.github/sts/{app_name}/{identity}.sts.yaml`

Pour `app=my-app` et `identity=ci`, le chemin se résout en `.github/sts/my-app/ci.sts.yaml`.

## Schéma de politique

| Champ | Type | Description |
|---|---|---|
| `issuer` | `string` | Revendication OIDC `iss` (correspondance exacte) |
| `subject` | `string` | Revendication OIDC `sub` (correspondance exacte) |
| `subject_pattern` | `regex` | Revendication OIDC `sub` (regex, utilisée lorsque `subject` est absent) |
| `claim_pattern` | `map[string]regex` | Revendications JWT supplémentaires à faire correspondre |
| `audience` | `string` | **Obligatoire.** Revendication OIDC `aud` attendue. Une politique sans elle accepterait des jetons émis pour toute autre relying party partageant l'émetteur (réutilisation de jeton inter-RP) et est rejetée à l'analyse. |
| `github.sources` | `list[{owner_id, repository_id}]` | **Obligatoire pour GitHub.com et pour un émetteur déclaré dans `oidc.github_issuers`.** Dépôts sources immuables exacts autorisés à utiliser la politique. |
| `github.target` | `{owner_id, repository_id}` | **Obligatoire pour GitHub.com et pour un émetteur déclaré dans `oidc.github_issuers`.** Dépôt cible immuable exact du jeton émis. |
| `permissions` | `map[string]string` | Autorisations de la GitHub App. Un **plafond**, pas une attribution figée : un appelant peut demander un sous-ensemble, ou un niveau inférieur, et recevoir un jeton limité à cela. Le niveau accepté dépend de la permission : la plupart acceptent `read` ou `write`, quatre acceptent aussi `admin`, et quelques-unes sont en lecture seule ou en écriture seule. |

> **`permissions` est un plafond.** C'est le maximum qu'une charge de travail correspondante peut obtenir, pas ce que porte chaque jeton. Un appelant qui omet le champ reçoit exactement cet ensemble ; celui qui demande moins reçoit moins. Demander une permission que la politique ne nomme pas, ou un niveau supérieur à celui qu'elle nomme, est rejeté avant qu'aucun jeton ne soit émis. Rédigez les politiques pour l'usage légitime le plus large d'une identité et laissez chaque appelant restreindre à ce dont sa tâche a besoin -- voir [Demander moins de privilèges]({{< relref "/reference/api#requesting-less-privilege" >}}). Les permissions propres de la GitHub App plafonnent à leur tour la politique, et chaque jeton couvre un seul dépôt : voir [Comment un jeton est limité]({{< relref "/concepts/security-model#how-a-token-is-scoped" >}}).

> **`audience` est obligatoire.** Chaque politique doit déclarer l'audience OIDC à laquelle elle fait confiance. La même valeur doit être transmise à `core.getIDToken(<audience>)` dans le workflow qui demande le jeton. Une `audience:` manquante est rejetée à l'analyse de la politique ; sinon, elle accepterait des jetons émis pour toute autre relying party partageant l'émetteur (réutilisation de jeton inter-RP).

Chaque politique exige au moins un sélecteur de charge de travail : `subject`, `subject_pattern` ou un `claim_pattern` non vide. Réservez ces sélecteurs au contexte, comme `ref` ou le chemin du workflow ; l'identité immuable de la source et de la cible va dans `github`, afin qu'un dépôt renommé garde la même autorisation. Les entrées de `github.sources[]` et `github.target` sont recherchées par `owner_id` / `repository_id` numériques ; consultez [Obtenir les identifiants immuables du propriétaire et du dépôt]({{< relref "/oidc-issuers/github-actions#getting-the-immutable-owner-and-repository-ids" >}}) pour trouver ces valeurs avec l'API GitHub avant d'écrire une politique.

La même liste de champs est publiée sous forme de schéma JSON. En configurant votre éditeur pour l'utiliser, un fichier de politique est validé pendant sa rédaction, avant même que le broker ne le voie : consultez [Schéma des politiques de confiance]({{< relref "/reference/policy-schema" >}}).

## Correspondance du sujet

Les politiques prennent en charge deux méthodes pour faire correspondre la revendication OIDC `sub` :

### Correspondance exacte (recommandée)

Utilisez `subject` pour une correspondance littérale et exacte. C'est l'option la plus sûre.

```yaml
issuer: https://token.actions.githubusercontent.com
subject: repo:org@123456/repo@456789:ref:refs/heads/main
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

### Expression régulière

Utilisez `subject_pattern` lorsque vous devez faire correspondre une plage de sujets (par exemple, toutes les branches d'un dépôt).

```yaml
issuer: https://token.actions.githubusercontent.com
subject_pattern: "repo:org@123456/repo@456789:.*"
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

> Préférez `subject` dès que possible. Une correspondance exacte supprime l'ambiguïté d'une large regex et rend la portée de la politique explicite.

## Modèles de revendications

`claim_pattern` est un mappage de noms de revendications JWT vers des expressions régulières. Utilisez-le pour exiger des contraintes d'identité supplémentaires au-delà de `iss` et `sub`.

```yaml
issuer: https://token.actions.githubusercontent.com
subject_pattern: "repo:myorg@123456/myrepo@456789:.*"
audience: https://sts.example.com
claim_pattern:
  job_workflow_ref: "myorg/myrepo/.github/workflows/deploy\\.yml@.*"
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
```

Cette politique ne correspond qu'au workflow `deploy.yml` de `myorg/myrepo`.

### Revendications personnalisées

GitHub Actions vous permet d'attacher des revendications personnalisées au jeton OIDC, y compris les [propriétés personnalisées](https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect#customizing-the-token-claims) du dépôt. Vous pouvez exiger ces revendications avec `claim_pattern` pour épingler les politiques à un environnement, un déploiement ou une propriété métier spécifique :

```yaml
issuer: https://token.actions.githubusercontent.com
subject_pattern: "repo:myorg@123456/myrepo@456789:.*"
audience: https://sts.example.com
claim_pattern:
  repository_owner: "^myorg$"
  environment: "^production$"
github:
  sources:
    - owner_id: "123456"
      repository_id: "456789"
  target:
    owner_id: "123456"
    repository_id: "456789"
permissions:
  deployments: write
```

Pour en savoir plus sur les revendications de jeton OIDC de GitHub, voir :

- [About security hardening with OpenID Connect](https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect)
- [Immutable subject claims for GitHub Actions OIDC tokens](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/)

## Portée d'organisation {#organization-level-scope}

Chaque jeton couvre aujourd'hui exactement un dépôt. Une requête nomme une portée de dépôt exacte (`scope=org/repo`) : le broker résout son nom canonique actuel en identifiants immuables du propriétaire et du dépôt, et émet le jeton avec `repository_ids` ne contenant que cet identifiant. Une requête au niveau de l'organisation (`scope=org`) est rejetée avec `400 bad_request` avant tout appel à GitHub.

Des attributions à l'échelle de l'organisation pourront venir plus tard, et seulement une fois que des ensembles typés de dépôts immuables et des attributions explicites à l'échelle de l'organisation seront couverts par une politique d'entreprise obligatoire. `org_policy_repo` peut toujours centraliser les fichiers de politique pour les requêtes à portée de dépôt ; il n'active pas de jetons à l'échelle de l'organisation.

### Résolution de politique {#policy-resolution}

Lorsque la même identité possède un fichier de politique à la fois dans le dépôt demandeur et dans le dépôt de politiques d'organisation, `policy_resolution` détermine lequel l'emporte :

| Mode | Ordre | En cas de collision | Utiliser lorsque |
|---|---|---|---|
| `org_first` *(par défaut)* | org → repli dépôt | **l'organisation l'emporte** | L'admin de l'organisation possède les noms d'identité ; les dépôts peuvent auto-gérer les identités non revendiquées par l'organisation. |
| `repo_first` *(obsolète)* | dépôt → repli org | le dépôt l'emporte | Rétrocompatibilité uniquement ; permet aux propriétaires de dépôt de remplacer la politique centralisée. Émet un avertissement d'obsolescence au démarrage. |
| `org_only` | dépôt d'organisation uniquement, sans repli | n/a | Interdire strictement l'auto-gestion. Les dépôts ne peuvent pas définir leurs propres politiques. |

```yaml
apps:
  default:
    app_id: 123456
    private_key_path: /etc/github-sts/keys/default.pem
    org_policy_repo: .github
    policy_resolution: org_first
```

Si `org_policy_repo` n'est pas défini, seul le dépôt demandeur est consulté, quel que soit le mode.

Créez le dépôt de politiques d'organisation avant de définir `org_policy_repo`, puis ajoutez-le à l'accès aux dépôts de l'installation de la GitHub App. Lorsqu'une recherche atteint ce dépôt et que l'installation ne peut pas le lire, github-sts refuse l'échange avec `502 upstream_error` et ne se rabat pas sur le dépôt demandeur : le dépôt illisible peut contenir la politique qui doit l'emporter. La ligne de journal au `trace_id` nomme `org_policy_repo` et indique quoi corriger.

## Étapes suivantes

- [Recettes de politiques]({{< relref "/concepts/policy-recipes" >}}): modèles à copier-coller pour les scénarios courants
- [Émetteurs OIDC]({{< relref "/oidc-issuers" >}}): configuration par fournisseur
- [Modèle de sécurité]({{< relref "/concepts/security-model" >}}): limites de confiance et modèle de menace
- [Schéma des politiques de confiance]({{< relref "/reference/policy-schema" >}}): validation des fichiers de politique dans l'éditeur et en ligne de commande
