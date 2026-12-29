---
title: Mises à niveau
description: Politique de compatibilité, processus de publication, guide de migration et guide de déploiement de la migration immutable-subject.
weight: 5
translationKey: upgrades
translationStatus: pending-review
---

## Politique de compatibilité

github-sts suit la [version sémantique](https://semver.org). Tant que le projet est en pré-1.0 :

- **Minor (`0.X.0`)**: nouvelles fonctionnalités et peut contenir des changements cassants ; lisez les notes de version avant la mise à niveau.
- **Patch (`0.0.X`)**: corrections de bugs et améliorations non cassantes.

Les changements cassants sont signalés en haut des notes de chaque version sur GitHub.

| Composant | Compatibilité |
|---|---|
| Client Go (`client/`) | Même majeure/mineure que le serveur ; les montées de version mineure peuvent ajouter des méthodes mais n'en supprimeront pas avant la 1.0. |
| Schéma de politique de confiance | Ajouts rétrocompatibles uniquement. Les nouveaux champs obligatoires (par ex. `audience`) sont introduits derrière une fenêtre d'obsolescence: voir les notes de version. |
| Configuration (YAML / env) | Ajouts rétrocompatibles uniquement. Les champs supprimés/renommés émettent un avertissement au démarrage pendant une version mineure avant suppression. |
| API HTTP (`/sts/exchange`) | Forme requête/réponse stable. De nouveaux paramètres optionnels et `code`s d'erreur peuvent être ajoutés ; les existants ne changent pas de sens. |

## Processus de publication

1. Les notes de version sont générées automatiquement par [release-please](https://github.com/googleapis/release-please) à partir des Conventional Commits.
2. Les changements cassants sont signalés manuellement dans la description de la version.
3. Les images Docker sont construites et signées avec la signature keyless cosign.
4. Le chart Helm est mis à jour dans une version coordonnée.

Consultez les [versions](https://github.com/Depthmark/github-sts/releases) pour l'historique complet.

## Migration : champ `audience`

Le champ `audience` est obligatoire dans chaque politique de confiance. Une politique sans lui est rejetée à l'analyse.

**Avant :**

```yaml
issuer: https://token.actions.githubusercontent.com
subject: repo:org/repo:ref:refs/heads/main
permissions:
  contents: read
```

**Après :**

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

Le bloc `github` et les identifiants dans `subject` sont obligatoires eux aussi. Pour trouver les vôtres, consultez [Obtenir les identifiants immuables du propriétaire et du dépôt]({{< relref "/oidc-issuers/github-actions#getting-the-immutable-owner-and-repository-ids" >}}).

**Migration étape par étape :**

1. Choisissez une valeur d'audience unique à votre déploiement STS (par ex. `https://sts.example.com`).
2. Ajoutez `audience:` à chaque politique de confiance.
3. Mettez à jour chaque appel `core.getIDToken()` des workflows pour utiliser l'audience choisie.
4. (Optionnel) Définissez `GITHUBSTS_OIDC_REQUIRED_AUDIENCE` comme défense en profondeur.
5. Déployez la version mise à jour de github-sts.
6. Vérifiez que les échanges réussissent ; surveillez les erreurs `audience_mismatch` dans les métriques et journaux.

## `immutable_subject` n'est pas un champ pris en charge

Le champ `immutable_subject` ne fait pas partie du schéma de politique : github-sts refuse une politique qui le contient, comme tout autre champ inconnu. Utilisez `subject` pour une correspondance exacte ou `subject_pattern` pour une regex.

**Avant :**

```yaml
issuer: https://token.actions.githubusercontent.com
immutable_subject: repo:myorg/myrepo:ref:refs/heads/main
permissions:
  contents: read
```

**Après :**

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

## Migration : étiquette `instance` des métriques de pool

La mise à niveau vers une version avec les [pools d'Apps]({{< relref "/reference/configuration#pools-dapps-rotation-multi-instances-pour-la-limite-de-débit" >}}) ajoute une étiquette `instance` à chaque métrique de GitHub App, de limite de débit et d'accessibilité qui existait déjà. Cela s'applique à chaque déploiement, pas seulement à ceux qui configurent `instances:` : une App à instance unique est normalisée en interne comme un pool d'une instance, donc elle porte quand même l'étiquette (voir [Métriques]({{< relref "/reference/metrics" >}})) :

```text
githubsts_token_exchanges_total
githubsts_token_exchange_duration_seconds
githubsts_github_api_calls_total
githubsts_github_tokens_issued_total
githubsts_github_rate_limit_limit
githubsts_github_rate_limit_remaining
githubsts_github_rate_limit_used
githubsts_github_rate_limit_reset_timestamp
githubsts_github_rate_limit_remaining_percent
githubsts_github_rate_limit_exceeded_total
githubsts_github_secondary_rate_limit_total
githubsts_github_secondary_rate_limit_retry_after_seconds
githubsts_github_reachable
githubsts_github_reachability_check_duration_seconds
githubsts_github_reachability_failures_total
```

**Si chaque App reste à instance unique,** le nombre de séries est inchangé : chacune des métriques ci-dessus a toujours exactement une série par App (par resource, par endpoint, etc.), avec simplement une étiquette de plus. Une requête qui n'exige pas un ensemble d'étiquettes exact continue de renvoyer le même résultat. La plupart des tableaux de bord et alertes n'ont pas besoin d'être modifiés.

**Si une App adopte un pool de N instances,** le nombre de séries de cette App pour chaque métrique ci-dessus est multiplié par N : une série par instance, pas une série agrégée. Un panneau ou une alerte écrit avant l'existence de l'étiquette affichera désormais, ou déclenchera une alerte sur, N séries distinctes au lieu d'une.

**Avant** (instance unique, ou avant la mise à niveau) :

```promql
githubsts_github_rate_limit_remaining_percent{github_app="checkout"} < 10
```

**Après** (agrégation sur le nombre d'instances de l'App, quel qu'il soit, pour que la requête conserve son ancienne signification quelle que soit la taille du pool) :

```promql
min(githubsts_github_rate_limit_remaining_percent{github_app="checkout"}) by (github_app) < 10
```

Ou, pour alerter sur un identifiant précis plutôt que sur toute l'App logique (nouvelle capacité, non obligatoire) :

```promql
githubsts_github_rate_limit_remaining_percent{github_app="checkout", github_app_instance="checkout-2"} < 10
```

**Migration étape par étape :**

1. Avant la mise à niveau, dressez la liste des panneaux de tableau de bord et des règles d'alerte référençant l'une des métriques ci-dessus.
2. Pour chacun, décidez s'il doit continuer à rapporter une valeur par App (l'envelopper dans `sum`/`min`/`max` `by (...)` en excluant `instance` du regroupement) ou commencer à rapporter le détail par instance (ajouter `instance` à la clause `by (...)` à la place).
3. Mettez à jour ces requêtes avant ou immédiatement après la mise à niveau ; le changement d'étiquette prend effet dès que la nouvelle version commence à servir du trafic.
4. Déployez.
5. Vérifiez que les panneaux affichent le nombre de séries attendu et que les alertes se déclenchent toujours dans les conditions attendues.

## Migration : `permissions` dans la réponse d'échange

La mise à niveau vers une version prenant en charge la [restriction des permissions]({{< relref "/reference/api#requesting-less-privilege" >}}) change ce que décrit le champ `permissions` d'une réponse `/sts/exchange` réussie.

**Avant :** l'ensemble de permissions de la politique de confiance, renvoyé tel quel depuis le fichier de politique.

**Après :** l'attribution que GitHub a réellement associée au jeton, relue depuis la réponse de création de jeton de GitHub.

Pour un appelant qui ne restreint rien, les deux coïncident sur chaque permission nommée par la politique, à une addition près : GitHub associe `metadata: read` à tout jeton d'installation, la réponse l'inclut donc désormais alors que ce n'était pas le cas auparavant. Les appelants qui vérifient une égalité stricte entre ce champ et leur politique de confiance verront une différence :

```jsonc
// politique : {"contents": "write"}
// avant
{ "permissions": {"contents": "write"} }
// après
{ "permissions": {"contents": "write", "metadata": "read"} }
```

**Migration pas à pas :**

1. Recherchez dans les clients le code qui compare le champ `permissions` de la réponse à un ensemble attendu. Les vérifications sur des clés individuelles ne sont pas affectées ; celles portant sur l'ensemble de la table doivent tenir compte de `metadata`.
2. Si un client utilisait ce champ pour découvrir ce qu'une identité a le *droit* de demander, faites-le pointer vers la politique de confiance. La réponse décrit un jeton émis, pas le plafond de la politique.
3. Déployez.
4. Vérifiez que `githubsts_github_token_permission_divergence_total` reste à zéro. Une valeur non nulle pour `direction="above_requested"` signifie que GitHub a émis un jeton plus large que demandé : investiguez avant de vous reposer sur la restriction.

## Migration : étiquette `narrowed` sur `githubsts_github_tokens_issued_total`

La même mise à niveau ajoute une étiquette `narrowed` (`"true"` / `"false"`) à `githubsts_github_tokens_issued_total`. Le changement est additif : une requête qui n'impose pas un ensemble d'étiquettes exact renvoie le même résultat qu'auparavant, et l'étiquette `permissions` existante continue de rapporter le plafond de la politique de confiance plutôt que l'ensemble effectif éventuellement restreint : sa cardinalité est donc inchangée.

Seules les requêtes qui fixent un ensemble d'étiquettes exact, ou qui regroupent selon toutes les étiquettes, doivent être mises à jour. Pour conserver le sens précédent quelle que soit la restriction :

```promql
sum(rate(githubsts_github_tokens_issued_total[5m])) by (github_app, scope)
```

La même version rend également la valeur de l'étiquette `permissions` **déterministe**. Elle était auparavant construite en parcourant une map Go, dont l'ordre est aléatoire : un même ensemble de permissions pouvait donc s'afficher `contents:write,issues:write` lors d'un appel et `issues:write,contents:write` au suivant, fractionnant silencieusement une seule série logique en jusqu'à `n!` variantes. La valeur est désormais triée par nom de permission.

Attendez-vous à un décalage ponctuel des séries lors de la mise à niveau : les anciennes variantes non triées cessent de recevoir des échantillons et une série triée unique prend le relais. Les compteurs étant cumulatifs par série, un `rate()` ou un `increase()` couvrant la mise à niveau peut accuser un creux. Agrégez l'étiquette si vous avez besoin de continuité de part et d'autre :

```promql
sum(rate(githubsts_github_tokens_issued_total[5m])) by (github_app, scope)
```

## Migration : renommage des étiquettes de métriques pour éviter les collisions Kubernetes

**Cette version renomme trois étiquettes sur toutes les métriques `githubsts_`. Chaque requête de tableau de bord et chaque règle d'alerte qui les sélectionne doit être mise à jour.**

| Ancienne étiquette | Nouvelle étiquette | Motif du changement |
|---|---|---|
| `app` | `github_app` | Étiquette de charge de travail Kubernetes, et étiquette de flux Loki |
| `instance` | `github_app_instance` | Cible de scrape Prometheus (`ip-du-pod:port`) |
| `endpoint` | `api_endpoint` | ServiceMonitor de Prometheus Operator : nom du port de service scrapé |

Une collision de ce type ne lève jamais d'erreur. Le scrape l'emporte silencieusement, et la valeur propre à l'application est soit renommée en `exported_*`, soit purement perdue. La panne ne se manifeste que par un panneau qui ne renvoie aucune ligne.

C'était déjà le cas. Une variable de tableau de bord « GitHub App Instance » fondée sur `exported_instance` restait définitivement vide, car cette étiquette n'existait sur aucune série : le scrape avait pris `instance` et la valeur du membre du pool n'y avait pas survécu. Sous les anciens noms, **aucune étiquette par instance n'était interrogeable sur les métriques.** Après ce renommage, `github_app_instance` existe et fonctionne.

**Avant :**

```promql
githubsts_github_rate_limit_remaining_percent{app="checkout", instance="checkout-2"} < 10
sum(rate(githubsts_github_tokens_issued_total[5m])) by (app)
githubsts_github_api_calls_total{endpoint="create_token"}
```

**Après :**

```promql
githubsts_github_rate_limit_remaining_percent{github_app="checkout", github_app_instance="checkout-2"} < 10
sum(rate(githubsts_github_tokens_issued_total[5m])) by (github_app)
githubsts_github_api_calls_total{api_endpoint="create_token"}
```

**Migration pas à pas :**

1. Recherchez `githubsts_` dans les tableaux de bord et les règles d'alerte, et listez chaque requête qui sélectionne ou regroupe sur `app`, `instance` ou `endpoint`.
2. Réécrivez-les avec les nouveaux noms. Toute requête qui utilisait auparavant `exported_app` ou `exported_instance` doit désormais utiliser simplement `github_app` / `github_app_instance` : le préfixe `exported_` n'existait qu'à cause de la collision et disparaît avec elle.
3. Déployez, puis vérifiez que les panneaux renvoient des lignes. Un panneau silencieusement vide est précisément le mode de défaillance que ce renommage corrige : vérifiez plutôt que de supposer.
4. La continuité des séries ne survit pas à un renommage d'étiquette : les anciennes séries s'arrêtent et de nouvelles commencent. Les requêtes de plage couvrant la mise à niveau montreront une rupture.

Un test de garde (`internal/metrics/labels_test.go`) fait désormais échouer la compilation si une métrique déclare `app`, `instance`, `job`, `endpoint`, `service`, `namespace`, `pod`, `container` ou `node` : cette classe de collision ne peut plus réapparaître.

## Migration : un jeton OIDC refusé est consommé

**Un refus consomme désormais le jeton OIDC, comme un succès le faisait déjà. Un appelant qui renvoie le même jeton après une réponse `4xx` reçoit `409 replay_detected`, même une fois la cause corrigée.** Un seul jeton valide ne peut donc plus demander une identité après l'autre et épuiser le quota GitHub que partagent toutes les équipes de cette App. Après une réponse `5xx`, le même jeton fonctionne encore. La [référence des réponses d'erreur]({{< relref "/reference/api#error-responses" >}}) liste les codes qui consomment un jeton.

`github-sts-action` ne demande aucun changement : elle demande un nouveau jeton à chaque exécution et n'en renvoie jamais un après une réponse `4xx`.

**Migration pas à pas :**

1. Recherchez les scripts et les services qui gardent un même jeton OIDC pour plusieurs échanges, et faites-leur demander un nouveau jeton à chaque essai.
2. Quand vous testez une politique de confiance à la main, demandez un nouveau jeton OIDC après chaque correction.
3. Un pod qui échange un jeton de compte de service projeté, comme le fait `client.STSTokenProvider`, envoie le même jeton jusqu'à ce que le kubelet le renouvelle. Après un refus, corrigez la cause, puis redémarrez le pod ou attendez le renouvellement.
4. Déployez, puis recherchez `jti_replay` dans le journal d'audit : juste après un refus du même `jti`, il signale un appelant qui répète encore un jeton refusé.

## Migration : une règle de bundle qui échoue refuse l'échange

**Une règle Rego qui appelle une fonction intégrée en échec, ou un bundle dont l'évaluation dépasse 5 secondes, refuse désormais l'échange avec `503 bundle_evaluation_failed`.** Auparavant, l'appel en échec était seulement indéfini : une règle qui refuse après une date d'expiration ne se déclenchait pas quand la date était mal formée, et l'appelant recevait un jeton. Aucun réglage ne rétablit l'ancien comportement.

La base de référence d'exemple ne demande aucun changement. Si vous exécutez vos propres bundles, essayez chacun d'eux avant la mise à niveau.

**Migration pas à pas :**

1. Évaluez chaque décision en mode strict, avec un fichier `input.json` pour chaque type d'échange que vous servez, valeurs mal formées comprises :

   ```bash
   opa eval --strict-builtin-errors -b bundle.tar.gz -i input.json 'data.sts.enterprise.v1.decision'
   ```

   Une erreur `eval_builtin_error` et le code de sortie `2` signifient qu'une règle échoue. `opa test` ne le signale pas : l'appel y reste indéfini, et le test peut réussir.
2. Faites vérifier la valeur par la règle avant l'appel de la fonction, et refusez quand la valeur est mal formée.
3. Faites de même pour les documents `metadata` et `inventory`. Une fonction qui échoue là, ou dans une sonde d'admission de la base de référence obligatoire, empêche l'installation initiale du bundle. Un rechargement en échec laisse le bundle précédent en place.
4. Déployez, puis recherchez `bundle_evaluation_failed` dans le journal d'audit : `error_reason` nomme la fonction en échec, ou indique `context deadline exceeded` quand le bundle a dépassé la limite.

## Migration : un émetteur `http` est refusé

**Une entrée de `oidc.allowed_issuers` qui n'est pas une URL `https` arrête désormais le broker au démarrage.** Avant, le broker acceptait un émetteur `http://` et récupérait sa découverte et ses clés de signature en HTTP clair, de sorte qu'un tiers sur le chemin réseau pouvait servir de fausses clés et signer des jetons pour n'importe quel subject. Un émetteur de bouclage (`http://localhost`, `http://127.0.0.1`, `http://[::1]`) reste accepté, pour un broker local pointé vers un serveur de test.

**Migration pas à pas :**

1. Vérifiez `oidc.allowed_issuers` (ou `GITHUBSTS_OIDC_ALLOWED_ISSUERS`) pour une entrée `http://`.
2. Passez cet émetteur en `https`, ou, s'il ne s'agit que d'un test local, gardez-le en bouclage.
3. Déployez, puis cherchez `must be an https URL` dans le journal de démarrage si le broker refuse encore.

## Liste de contrôle avant mise à niveau

1. Lisez les notes de version pour les changements cassants.
2. Lisez [Compatibilité]({{< relref "/integrations/compatibility" >}}) pour les incompatibilités connues.
3. Testez dans un environnement de pré-production.
4. Mettez à jour les politiques de confiance si des changements de schéma sont requis.
5. Déployez avec une stratégie canary ou blue-green.
6. Surveillez `githubsts_oidc_validation_errors_total` et `githubsts_token_exchanges_total` pour les régressions.
