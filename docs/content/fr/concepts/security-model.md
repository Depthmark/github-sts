---
title: Modèle de sécurité
description: Limites de confiance, privilège minimal, liaison d'audience, prévention de rejeu, portée explicite du sujet, attentes de journalisation et modèle de menace.
weight: 2
translationKey: security-model
translationStatus: pending-review
---

## Principes de conception

github-sts repose sur cinq principes de sécurité :

### 1. Zéro crédentiel stocké

github-sts ne stocke jamais de jetons OIDC, de PAT GitHub ni de crédentiels à longue durée de vie. Le seul secret qu'il peut détenir est la clé privée de la GitHub App, montée depuis un magasin de secrets (Kubernetes Secret, Vault). Avec un [signer]({{< relref "/reference/configuration#signer" >}}), il n'en détient aucun : la clé reste dans Azure Key Vault ou dans Vault Transit, et github-sts ne reçoit que les signatures du JWT de l'App.

### 2. Privilège minimal

Chaque échange de jeton est médié par une **politique de confiance** qui fixe le maximum que peut recevoir la charge de travail demandeuse. Si aucune politique ne correspond, l'échange est rejeté : aucun repli n'accorde un accès étendu.

La politique est un plafond plutôt qu'une attribution figée. Un appelant peut en demander un sous-ensemble, ou un niveau inférieur, et recevoir un jeton limité à cela exactement ([Demander moins de privilèges]({{< relref "/reference/api#requesting-less-privilege" >}})). Comme cette restriction ne peut que réduire les privilèges, elle ne nécessite aucune activation : une requête nommant une permission que la politique n'accorde pas, ou un niveau supérieur à celui qu'elle accorde, est rejetée avec un `400` avant qu'aucun jeton ne soit émis. Une même politique peut ainsi servir une tâche en lecture seule et une tâche qui écrit, sans imposer de choix entre une seconde politique et un jeton surprivilégié.

Cette restriction est appliquée par GitHub, et pas seulement demandée. Le broker lit l'objet `permissions` que GitHub renvoie lors de la création du jeton et le compare à ce qui a été demandé. Une attribution plus large que la requête incrémente `githubsts_github_token_permission_divergence_total{direction="above_requested"}` et journalise un avertissement : un jeton qui dépasse silencieusement sa requête devient visible au lieu d'être supposé impossible.

#### Comment un jeton est limité {#how-a-token-is-scoped}

Chaque jeton que renvoie github-sts couvre un seul dépôt et au plus les permissions qu'accorde sa politique de confiance, quelle que soit l'étendue des permissions et de l'installation de la GitHub App. Prenons une App enregistrée avec `contents: write` et `actions: write`, installée sur tous les dépôts de `myorg`, et cette politique dans `myorg/myrepo/.github/sts/default/ci.sts.yaml` :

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

| Requête d'un workflow `main` de `myorg/myrepo` | Résultat |
|---|---|
| `scope=myorg/myrepo` | Un jeton avec `contents: read` et `metadata: read` sur `myorg/myrepo` seulement. Il n'a aucune permission `actions` et n'atteint aucun autre dépôt. |
| `scope=myorg/myrepo` avec `permissions: {"contents": "read"}` | Le même jeton |
| `scope=myorg/myrepo` avec `permissions: {"actions": "write"}` | `400 bad_request` : l'App détient `actions: write`, mais la politique ne l'accorde pas |
| `scope=myorg/otherrepo` | Décidé par la politique de `myorg/otherrepo`, pas par celle-ci. Une copie de cette politique dans ce dépôt est refusée avec `403 policy_denied`, car son `github.target` fixe l'identifiant de dépôt de `myrepo`. |
| `scope=myorg` | `400 bad_request` : les portées d'organisation sont rejetées |

Quatre limites produisent ce jeton, et chacune ne peut que réduire ce que la précédente autorise :

1. **La GitHub App.** Ses permissions, telles qu'acceptées sur l'installation, et les dépôts sur lesquels elle est installée. GitHub refuse tout jeton qui les dépasse : l'appelant reçoit `502 upstream_error`, et la ligne de journal au `trace_id` nomme la permission ou le dépôt manquant.
2. **La politique de confiance.** Ses `permissions` sont le maximum qu'une charge de travail correspondante peut obtenir. Quand aucune politique ne correspond à la charge de travail, l'échange est refusé avec `403` avant qu'un jeton ne soit émis pour l'appelant.
3. **La requête de l'appelant.** Les `permissions` facultatives restreignent le jeton sous la politique, comme le décrit [Demander moins de privilèges]({{< relref "/reference/api#requesting-less-privilege" >}}). Une requête au-dessus de la politique est refusée avec `400 bad_request` avant qu'un jeton ne soit émis pour l'appelant.
4. **Un seul dépôt.** Le paramètre `scope` nomme exactement un dépôt (`org/repo`). github-sts le résout en son identifiant de dépôt immuable et émet le jeton avec `repository_ids` ne contenant que cet identifiant : GitHub lie donc le jeton à ce dépôt, même quand l'App est installée sur tous les dépôts.

Les portées d'organisation sont rejetées aujourd'hui. Des attributions à l'échelle de l'organisation pourront venir plus tard, et seulement derrière une politique d'entreprise obligatoire : voir [Portée d'organisation]({{< relref "/concepts/trust-policies#organization-level-scope" >}}).

github-sts émet aussi des jetons pour ses propres lectures et ne les renvoie jamais : `metadata: read` sur le dépôt demandé pour résoudre son identifiant, `contents: read` sur le dépôt qui contient la politique et, tant que `metrics.rate_limit_poll_enabled` est actif (c'est le cas par défaut), `metadata: read` sur toute l'installation pour lire sa limite de débit.

### 3. Liaison d'audience

Chaque politique de confiance doit déclarer une `audience`, et chaque jeton OIDC doit porter cette audience. Cela empêche la réutilisation de jeton inter-RP : un jeton émis pour un autre service ne peut pas être échangé auprès de github-sts.

### 4. Prévention de rejeu

Le `jti` de chaque jeton OIDC est suivi. Si le même `jti` apparaît deux fois dans la fenêtre de rejeu, la seconde requête est rejetée. Dans les déploiements multi-réplicas, utilisez Redis pour partager le cache JTI entre les instances.

### 5. Portée explicite du sujet

Les politiques de confiance font correspondre l'identité de la charge de travail via `subject` ou `subject_pattern` par rapport à la revendication OIDC `sub`. Préférez un `subject` exact (dépôt et référence) afin que la portée de la politique soit explicite. Un `subject_pattern` large correspond à n'importe quel sujet ; gardez-le aussi étroit que possible.

## Limites de confiance

```
┌─────────────────────────────────────────────────────────┐
│  Charge de travail (runner CI, fonction cloud, etc.)    │
│  - Détient un jeton OIDC                                │
│  - Non fiable : toute charge de travail peut présenter  │
│    n'importe quel jeton                                 │
└──────────────┬──────────────────────────────────────────┘
               │ Jeton OIDC (jeton Bearer)
               ▼
┌─────────────────────────────────────────────────────────┐
│  github-sts                                             │
│  - Valide la signature, l'expiration, les revendications│
│  - Charge et évalue la politique de confiance           │
│  - Émet un jeton d'installation à portée limitée        │
│  - Fiable : le STS est le point d'application de la     │
│    politique                                           │
└──────────────┬──────────────────────────────────────────┘
               │ Jeton d'installation
               ▼
┌─────────────────────────────────────────────────────────┐
│  API GitHub                                             │
│  - Accepte les jetons d'installation                    │
│  - Fiable : le jeton est cryptographiquement lié à l'App│
└─────────────────────────────────────────────────────────┘
```

## Modèle de menace

### Menaces atténuées

| Menace | Atténuation |
|---|---|
| **Rejeu de jeton** | Le cache JTI (mémoire ou Redis) rejette les valeurs `jti` dupliquées |
| **Réutilisation de jeton inter-RP** | Champ `audience` obligatoire dans chaque politique + vérification optionnelle `oidc.required_audience` au niveau du serveur |
| **Contrefaçon de jeton OIDC** | La validation JWKS vérifie la signature du jeton par rapport aux clés publiques de l'émetteur |
| **Acceptation de jeton expiré** | L'expiration JWT (`exp`) et l'émission (`iat`) sont requises et validées ; `nbf` est vérifié lorsqu'il est présent |
| **Usurpation d'émetteur** | Le `kid` doit correspondre à une clé du JWKS découvert ; l'hôte JWKS doit être l'hôte de l'émetteur ou figurer dans `trusted_jwks_hosts` |
| **Élévation de privilèges** | Chaque jeton est plafonné par l'App, puis par la politique de confiance, puis par la requête, et couvre un seul dépôt ; sans politique correspondante, pas de jeton ([Comment un jeton est limité](#how-a-token-is-scoped)) |
| **Exfiltration de secrets** | Aucun secret à longue durée stocké ; clés privées montées en lecture seule depuis des magasins de secrets, ou gardées dans un coffre de clés avec un signer pour que le processus ne les détienne jamais |
| **Déni de service** | Limitation de débit par IP, tailles de corps de requête bornées et un cache JWKS plafonné à 100 entrées |

### Menaces non atténuées

| Menace | Raison | Contrôle recommandé |
|---|---|---|
| **Compromission de la clé privée de la GitHub App** | Si la clé privée fuit, un attaquant peut émettre des jetons arbitraires | Gardez la clé dans un coffre de clés avec un signer, pour qu'elle ne puisse pas fuir de github-sts ; renouvelez les clés ; surveillez `githubsts_github_tokens_issued_total` pour les anomalies |
| **Écoute réseau** | github-sts écoute sur HTTP simple sauf si le TLS natif est activé | Terminez le TLS à l'ingress/Gateway, ou activez le TLS/mTLS natif pour les déploiements autonomes ou le re-chiffrement Gateway→backend |
| **Compromission de l'émetteur OIDC** | Si l'émetteur est compromis, il peut émettre des jetons valides | Utilisez `allowed_issuers` de façon restrictive ; surveillez `githubsts_oidc_validation_errors_total` |
| **Compromission de Redis (backend JTI)** | Un attaquant avec accès à Redis peut vider le cache JTI | Utilisez des ACL Redis, TLS et des politiques réseau |

## Liste de contrôle de déploiement sécurisé

- [ ] `oidc.allowed_issuers` est défini avec des URL d'émetteurs explicites
- [ ] `oidc.required_audience` est défini avec une valeur spécifique au déploiement
- [ ] `jti.backend` est `redis` pour les déploiements multi-réplicas
- [ ] Les clés privées de la GitHub App sont gardées dans un coffre de clés avec un signer, ou montées depuis un magasin de secrets, jamais intégrées aux images
- [ ] `/health` et `/ready` sont reliés aux sondes de vivacité/préparation
- [ ] `/metrics` est collecté par Prometheus
- [ ] Le journal d'audit est transmis au SIEM
- [ ] Le TLS se termine à l'ingress/Gateway, ou le TLS/mTLS natif est activé pour les déploiements autonomes
- [ ] Les limites de débit sont configurées

## Journalisation et audit

Chaque échange de jeton produit une entrée de journal d'audit structurée contenant :

- `trace_id`: corrèle le code d'erreur de la réponse à la raison côté serveur
- `issuer`, `subject`: les revendications du jeton OIDC
- `scope`, `app`, `identity`: les paramètres de l'échange
- `jti`: l'ID JWT du jeton
- `result`: `success`, `policy_denied`, `oidc_invalid`, etc.
- `error_reason`: la raison d'un échange rejeté
- `duration_ms`: la latence de l'échange
- `user_agent`, `remote_ip`: les métadonnées de la requête
- `policy_repository`, `policy_path`: le fichier qui a régi cet échange
- `policy_blob_sha`: le hachage d'objet git des octets de politique exactement évalués
- `policy_source`: `centralized` (dépôt de politiques de l'organisation) ou `repository` (dépôt demandeur)
- `installation_permissions`: ce que détient l'installation de la GitHub App sur l'organisation
- `policy_permissions`: le plafond de la politique de confiance, enregistré dès que la politique est reconnue bien formée
- `requested_permissions`: la demande de restriction de l'appelant, absente si l'appelant n'a rien restreint
- `granted_permissions`: ce que GitHub a réellement associé au jeton, absent si aucun jeton n'a été émis

### Provenance de la politique

`bundle_digest` a toujours identifié le bundle Rego ayant filtré une décision. La politique de confiance YAML constitue l'autre moitié de cette décision, et celle qui nomme les permissions : elle reçoit donc la même empreinte.

```text
policy_repository=myorg/.github-private
policy_path=.github/sts/default/ci.sts.yaml
policy_blob_sha=58970eea7611182acab5675ba8f56451ca607cda
policy_source=centralized
```

`policy_blob_sha` est le hachage d'objet propre à git des octets analysés, calculé localement à partir du contenu déjà récupéré : l'enregistrer ne coûte donc aucun appel supplémentaire à l'API GitHub. La valeur est vérifiable hors ligne à partir d'un clone :

```bash
# le journal correspond-il à ce que contient le dépôt aujourd'hui ?
git hash-object .github/sts/default/ci.sts.yaml

# quels commits ont introduit ces octets exacts ?
git log --find-object=58970eea7611182acab5675ba8f56451ca607cda
```

L'adressage par contenu est délibéré. Un hachage de blob survit aux force-push et aux rebases, et deux commits portant des octets de politique identiques constituent la même politique du point de vue de l'audit. Le commit reste atteignable, à la demande, via `--find-object`. Le hachage est en SHA-1 parce que git est en SHA-1 : l'objectif est de correspondre à l'identité git, et la valeur est un enregistrement de ce qui a été évalué, jamais une entrée d'une décision d'autorisation.

`policy_source` indique quel côté a remporté la résolution. Ce n'est pas cosmétique : en [résolution `repo_first`]({{< relref "/concepts/trust-policies#policy-resolution" >}}), le propriétaire d'un dépôt peut supplanter la politique centralisée de l'organisation, et le journal d'audit est le seul endroit où cette différence reste visible a posteriori.

### La chaîne de privilèges

Ces quatre champs forment une chaîne décroissante, chacun borné par celui du dessus :

```text
level=INFO msg=audit trace_id=… scope=myorg/myrepo app=default identity=ci result=success
  installation_permissions=administration:write,contents:write,issues:write,metadata:read
  policy_permissions=contents:write,issues:write
  requested_permissions=contents:read
  granted_permissions=contents:read,metadata:read
```

Chaque niveau répond à une question que les autres ne couvrent pas :

| Champ | Question à laquelle il répond | Qui l'a restreint |
|---|---|---|
| `installation_permissions` | Que peut faire ce broker sur cette organisation, au maximum ? | L'administrateur de l'organisation, à l'installation de l'App |
| `policy_permissions` | Que cette identité a-t-elle le droit d'obtenir ? | L'auteur de la politique de confiance |
| `requested_permissions` | Qu'est-ce que cet appelant comptait utiliser ? | La charge de travail, à chaque requête |
| `granted_permissions` | Que peut réellement faire ce jeton ? | GitHub, au moment de l'émission |

Lus ensemble, ils distinguent deux constats très différents. Un écart entre `requested` et `granted` signifie que la restriction n'est pas honorée en amont : c'est un défaut. Un écart entre `installation_permissions` et `policy_permissions` signifie que l'App est provisionnée au-delà de ce qu'aucune politique n'utilise : ce n'est pas un défaut de l'échange, mais un privilège permanent qu'une compromission de la clé privée du broker offrirait à un attaquant. L'exemple ci-dessus montre une App détenant `administration: write` qu'aucune politique ne demande.

`installation_permissions` est l'attribution acceptée de l'installation, et non les permissions déclarées de l'App. Les deux diffèrent dès que l'App déclare une permission que l'administrateur de l'organisation n'a pas encore acceptée ; c'est l'ensemble accepté qui fait foi. Le champ est absent, et non vide, lorsque le cache d'installation a expiré entre l'émission et la journalisation : « plafond inconnu » et « aucun plafond » sont des conclusions opposées.

Dans le fichier d'audit JSON, ce sont des objets ; dans le flux slog, ce sont des chaînes triées de la forme `nom:niveau,…`, sur lesquelles un agrégateur de journaux peut regrouper et filtrer.

Le `trace_id` est renvoyé dans la réponse d'erreur JSON afin que les clients puissent corréler leur rejet au journal côté serveur. Les champs `error` et `code` de la réponse sont délibérément génériques ; la raison complète n'apparaît que dans les journaux.
