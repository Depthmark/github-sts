---
title: Référence API
description: Points de terminaison HTTP, méthodes, paramètres, réponses, codes d'erreur, vérifications de santé et exemples client Go.
weight: 1
translationKey: api
translationStatus: pending-review
---

## Échange de jeton

### `GET /sts/exchange`

Échangez un jeton Bearer OIDC contre un jeton d'installation GitHub à portée limitée.

| Paramètre | Obligatoire | Description |
|---|---|---|
| `scope` | Oui | `org/repo` (niveau dépôt) ou `org` (niveau organisation) |
| `identity` | Oui | Sélecteur de politique ; correspond à `{base_path}/{app}/{identity}.sts.yaml`. Jusqu'à 100 lettres, chiffres, `.`, `_`, `-` et `/`. Un segment de chemin vide, `.` ou `..` renvoie `400 bad_request`. |
| `app` | Non | Nom de l'App (par défaut à l'App unique configurée) |
| `permission` | Non | Paire `nom:niveau`, répétable, restreignant le jeton en deçà de ce que la politique de confiance autorise. Omettez-la pour recevoir tout ce que la politique accorde. |

```bash
curl -H "Authorization: Bearer $OIDC_TOKEN" \
  "http://localhost:8080/sts/exchange?scope=myorg/myrepo&app=default&identity=ci"
```

### `POST /sts/exchange`

Même point de terminaison, variante avec corps JSON. L'objet `permissions` est la forme « corps de requête » du paramètre `permission`.

```bash
curl -X POST -H "Authorization: Bearer $OIDC_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"scope":"myorg/myrepo","app":"default","identity":"ci"}' \
  http://localhost:8080/sts/exchange
```

### Demander moins de privilèges {#requesting-less-privilege}

La politique de confiance est un plafond, pas une attribution figée. Un appelant peut demander un sous-ensemble des permissions de la politique, ou un niveau inférieur à celui qu'elle autorise, et recevoir un jeton limité à cela exactement. Une même politique peut ainsi servir une tâche en lecture seule et une tâche qui écrit, sans imposer ni une seconde politique ni un jeton surprivilégié. Les permissions propres de la GitHub App plafonnent à leur tour la politique, et chaque jeton couvre le seul dépôt indiqué dans `scope` : voir [Comment un jeton est limité]({{< relref "/concepts/security-model#how-a-token-is-scoped" >}}).

```bash
# la politique accorde contents:write et issues:write.
# cette tâche ne fait que lire : elle ne demande que cela.
curl -X POST -H "Authorization: Bearer $OIDC_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"scope":"myorg/myrepo","app":"default","identity":"ci","permissions":{"contents":"read"}}' \
  http://localhost:8080/sts/exchange

# la même requête en GET
curl -H "Authorization: Bearer $OIDC_TOKEN" \
  "http://localhost:8080/sts/exchange?scope=myorg/myrepo&app=default&identity=ci&permission=contents:read"
```

Cette restriction ne peut que réduire les privilèges : elle ne nécessite donc aucune activation dans la politique de confiance. Chaque entrée doit déjà être accordée par la politique, au même niveau ou à un niveau supérieur. Toute autre demande constitue une tentative d'élévation et renvoie `400 bad_request` avant qu'aucun jeton ne soit émis :

| La politique accorde | Requête | Résultat |
|---|---|---|
| `contents: write` | `contents: read` | Le jeton porte `contents: read` |
| `contents: write` | `contents: write` | Le jeton porte `contents: write` |
| `contents: write`, `issues: write` | `contents: read` | Le jeton porte uniquement `contents: read` ; `issues` est retiré |
| `contents: write` | `packages: write` | `400` -- non accordé par la politique |
| `contents: write` | `contents: admin` | `400` -- au-dessus du plafond de la politique |
| `contents: write` | `{}` (objet vide) | `400` -- omettez plutôt le champ |

Omettre entièrement le champ conserve le comportement précédent : le jeton reçoit tout ce que la politique accorde.

Le corps d'erreur reste volontairement générique et ne nomme aucune permission : un appelant qui ne peut pas lire la politique de confiance ne peut donc pas la reconstituer en sondant le point de terminaison. Les opérateurs obtiennent la raison complète dans le journal d'audit via `trace_id`.

### Réponse

**Succès (200) :**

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

Le jeton `ghs_…` renvoyé est un jeton d'installation GitHub App standard.

`expires_in` est la durée de vie restante du jeton, en secondes entières. C'est le champ que
l'échange de jeton OAuth 2.0 (RFC 8693) définit à cet usage. Le serveur le calcule à partir de
l'expiration renvoyée par GitHub avec le jeton et le mesure au moment où il écrit la réponse :
lisez-le plutôt que de coder en dur la durée de vie actuelle d'une heure appliquée par GitHub.
Renouvelez le jeton avant que la valeur n'atteigne zéro, car il cesse alors de fonctionner.

Le champ est absent lorsque GitHub n'a renvoyé aucune expiration exploitable. Le jeton reste
valide : repliez-vous sur votre propre intervalle de renouvellement au lieu de traiter cette
absence comme une erreur.

`permissions` rapporte l'attribution que GitHub a réellement associée au jeton, relue depuis la réponse de création de jeton de GitHub. Ce n'est ni le plafond de la politique de confiance, ni la requête. Ce champ peut légitimement différer des deux : GitHub ajoute `metadata: read` à tout jeton d'installation, et une requête restreinte rapporte l'ensemble restreint. Pour savoir ce qu'une identité a le droit de demander, consultez sa politique de confiance plutôt que ce champ.

### Réponses d'erreur {#error-responses}

Les réponses d'erreur partagent cette forme :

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

`error` est délibérément générique afin que les attaquants ne puissent pas sonder le validateur. Utilisez le champ `code` (le code d'erreur lisible par machine) pour brancher dans votre logique cliente, et `trace_id` pour corréler avec les journaux serveur/audit (la ligne de journal porte la raison complète). `help` indique à une personne quoi faire du `code`, en anglais sauf si la requête demande le français : voir [Aide en anglais ou en français](#help-language).

| Statut | `code` | Que corriger |
|---|---|---|
| `400` | `bad_request` | Paramètres de requête manquants/invalides, portée cible malformée ou non canonique, portée organisation non prise en charge, corps JSON invalide, ou permissions demandées que la politique de confiance n'autorise pas. |
| `403` | `oidc_invalid` | Jeton OIDC rejeté (manquant/expiré, signature invalide, `iss` inconnu, `kid` manquant, malformé). Rafraîchissez ou réémettez le jeton ; vérifiez `allowed_issuers`. |
| `403` | `github_identity_invalid` | L'identité source GitHub.com n'a pas les revendications d'identifiants immuables, a des revendications de dépôt contradictoires, ou utilise un `sub` hérité alors que les sujets immuables sont exigés. Vérifiez les paramètres OIDC du dépôt et la raison d'audit au `trace_id`. |
| `403` | `audience_mismatch` | L'`aud` du jeton ne correspond pas à l'`audience:` de la politique. Transmettez la bonne valeur à `core.getIDToken(<audience>)` ou mettez à jour la politique. |
| `403` | `app_unknown` | `?app=` ne correspond à aucune App configurée. Vérifiez l'orthographe ou omettez-le lorsqu'une seule App est configurée. |
| `403` | `issuer_not_enabled` | L'émetteur du jeton est déclaré dans `oidc.github_issuers`, et l'App demandée ne figure pas dans sa liste `apps`. Ajoutez-y l'App ou demandez une App qu'elle contient. |
| `403` | `policy_not_found` | Aucun `.sts.yaml` pour ce `scope/app/identity`. Vérifiez le chemin du fichier : `{base_path}/{app}/{identity}.sts.yaml` dans le dépôt cible (ou le dépôt de politiques d'organisation). |
| `403` | `trust_policy_invalid` | La politique chargée est malformée, n'a pas de sélecteur de charge de travail ni la liaison d'identifiants GitHub requise, ou enfreint autrement le contrat de politique. Corrigez la politique cible ; les détails figurent dans le journal d'audit. |
| `403` | `policy_denied` | La politique existe mais l'évaluation a échoué (subject, claim_pattern). Consultez la ligne de journal d'audit au `trace_id` pour l'écart précis. |
| `403` | `org_policy_denied` | La politique d'entreprise a été évaluée et a refusé l'échange après que la politique YAML l'a autorisé. Consultez `bundle_decisions` dans l'audit pour le bundle, le package, la règle, l'exception et la raison. |
| `405` | `method_not_allowed` | Le point de terminaison n'accepte pas cette méthode. L'en-tête `Allow` nomme celles qu'il accepte : `GET, POST` pour `/sts/exchange`, `POST` pour `/sts/v1/trust-policy/validate`, et `GET, HEAD` pour `/sts/v1/trust-policy.json`. |
| `409` | `replay_detected` | Le jeton OIDC a déjà reçu sa réponse, un jeton GitHub ou un refus. Corrigez la cause d'un refus, puis obtenez un nouveau jeton OIDC. |
| `503` | `oidc_unavailable` | Le serveur n'a pas pu récupérer les clés de l'émetteur du jeton, et n'a donc jamais évalué le jeton. Réessayez après `Retry-After` secondes avec le même jeton. Si l'erreur persiste, vérifiez l'accès du serveur aux points de terminaison de découverte et `jwks_uri` de l'émetteur. |
| `503` | `bundle_stale` | Un bundle configuré est plus ancien que `max_staleness` et refuse les échanges dans ce cas (`fail_mode: closed`). Rétablissez la récupération ou la vérification du bundle, ou relevez `max_staleness` en connaissance de cause. |
| `503` | `bundle_unavailable` | Le mode requis n'a pas pu prouver la participation de la base de référence obligatoire. Rétablissez la base de référence globale et réessayez. |
| `503` | `bundle_evaluation_failed` | L'évaluation du bundle a échoué, par exemple sur un délai dépassé, une erreur stricte de fonction intégrée ou un résultat de décision malformé. Consultez le journal du serveur au `trace_id`. |
| `500` | `internal_error` | Problème côté serveur (backend de cache, mauvaise configuration de l'App). Consultez les journaux serveur au `trace_id`. |
| `502` | `upstream_error` | Échec de la récupération de politique ou de l'émission du jeton GitHub. Consultez les journaux serveur au `trace_id`. |

Une réponse `502` porte `Retry-After` en secondes lorsque GitHub a limité le débit de l'App, a répondu par une erreur 5xx ou n'a pas répondu à temps : attendez ce délai, puis réessayez. Après une limite de débit, la valeur est l'heure de réinitialisation donnée par GitHub, plafonnée à une heure ; après une erreur 5xx ou un délai dépassé, elle vaut 10 secondes. Une réponse `502` sans `Retry-After` n'aboutira pas en réessayant tant qu'un opérateur n'a pas corrigé la cause.

Demandez un nouveau jeton OIDC après toute réponse `4xx`, et ne renvoyez le même qu'après une réponse `5xx`. Un jeton donne droit à une seule réponse définitive : répéter un jeton refusé ne coûte donc rien au quota GitHub de l'App.

| Réponse | Le même jeton OIDC ensuite |
|---|---|
| Succès, `app_unknown`, `issuer_not_enabled`, `policy_not_found`, `trust_policy_invalid`, `audience_mismatch`, `policy_denied` ou `org_policy_denied` | Consommé. Une seconde utilisation reçoit `409 replay_detected` sans appel à GitHub, quels que soient `scope`, `app` ou `identity`. |
| `bad_request` | Consommé si la portée cible n'est pas canonique ou si une permission demandée dépasse la politique de confiance. Toute autre requête malformée est refusée avant que le serveur ne lise le jeton, qui reste utilisable. |
| `oidc_invalid`, `github_identity_invalid`, ou `audience_mismatch` face au `required_audience` du serveur | Refusé de nouveau avec le même `code`, sans appel à GitHub. |
| `method_not_allowed` | Toujours utilisable : le serveur n'a jamais lu le jeton. |
| Toute réponse `5xx` | Toujours utilisable : le serveur évalue de nouveau le jeton. |

Donnez à votre client un délai d'attente supérieur à 25 secondes. C'est à ce moment que le serveur met fin à un échange retardé par une dépendance lente : il n'appelle plus GitHub, consigne l'échec dans le journal d'audit et répond par une erreur `5xx`, si bien que le même jeton OIDC reste utilisable.

Le serveur termine un échange même si l'appelant se déconnecte avant la réponse : raccrocher ne rend donc pas le jeton. Un appelant dont le délai a expiré peut recevoir `409 replay_detected` s'il renvoie le même jeton : il doit en demander un nouveau.

Les événements d'audit liés aux bundles incluent toujours `bundle_enforcement`. Une fois le chemin des bundles atteint, `bundle_digest` et `org_decision.applicable` / `org_decision.evaluated` enregistrent la participation ; les évaluations terminées ajoutent `bundle_decisions`. Cela distingue `org_policy_denied` des échecs de dépendance et d'évaluation.

### Aide en anglais ou en français {#help-language}

Lisez quoi corriger en français, ou dans les deux langues, en envoyant `Accept-Language` avec la requête :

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

La langue au poids le plus élevé l'emporte, et une région comme `fr-CA` compte pour sa langue. Quand l'anglais et le français partagent le poids le plus élevé, `help` contient les deux :

| `Accept-Language` | `help` contient | `Content-Language` |
|---|---|---|
| Absent, `*`, ou seulement des langues non prises en charge comme `de` | `en` | `en` |
| `fr` ou `fr-CA` | `fr` | `fr` |
| `en, fr` | `en` et `fr` | `en, fr` |
| `fr, en;q=0.9` | `fr` | `fr` |

Toute réponse qui contient `help` envoie aussi `Vary: Accept-Language`. Le texte d'aide est fixe pour chaque `code` : il ne cite jamais votre jeton, votre requête ni une politique de confiance, il ne révèle donc rien de plus que `code`, et la raison exacte reste dans le journal d'audit au `trace_id`. `error`, `code` et `trace_id` gardent les mêmes valeurs dans toutes les langues : basez votre logique sur `code`, jamais sur `help`.

## Validation des politiques de confiance

### `POST /sts/v1/trust-policy/validate`

Valider et analyser le contenu de `.github/sts/{app}/{identity}.sts.yaml` pour l'outillage d'éditeur tel que VS Code. Ce point de terminaison valide uniquement le contrat YAML de la politique de confiance. Il n'évalue pas les bundles Rego d'entreprise et ne renvoie jamais l'inventaire des exceptions.

Ce point de terminaison ne demande aucun identifiant d'accès. Il refuse donc une politique de plus de 32 Ko, ou dont un objet contient plus de 100 clés, et refuse les alias YAML, les tags explicites et les clés de fusion, avant de la décoder : une seule requête ne peut pas monopoliser le processeur du broker ni épuiser sa mémoire. Avec `rate_limit.enabled`, ses requêtes et celles vers `/sts/exchange` partagent un même budget par adresse IP, et une requête au-delà de ce budget reçoit un `429`.

Envoyer du YAML brut :

```bash
curl -X POST http://localhost:8080/sts/v1/trust-policy/validate \
  -H "Content-Type: application/x-yaml" \
  --data-binary @.github/sts/default/ci.sts.yaml
```

Ou envoyer du JSON :

```bash
curl -X POST http://localhost:8080/sts/v1/trust-policy/validate \
  -H "Content-Type: application/json" \
  -d '{"content":"issuer: https://issuer.example.com\nsubject: workload-1\naudience: https://sts.example.com\npermissions:\n  contents: read\n"}'
```

Une validation réussie renvoie `200` avec `valid: true` et le YAML formaté de façon canonique :

```json
{
  "valid": true,
  "diagnostics": [],
  "formatted": "issuer: https://issuer.example.com\nsubject: workload-1\naudience: https://sts.example.com\npermissions:\n    contents: read\n"
}
```

Un contenu de politique invalide renvoie `422` avec des diagnostics :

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

Les niveaux de diagnostic sont `error` ou `warning`. Les erreurs comprennent les erreurs d'analyse YAML, les champs inconnus, les conflits de sélecteurs, le champ `repositories` non pris en charge, les identifiants immuables invalides, ainsi que les mêmes erreurs de validation de politique appliquées par le chemin d'échange.

`message` énonce la constatation précise, en anglais. `help` indique quoi faire du `code` du diagnostic, dans les langues que choisit `Accept-Language`, selon les règles décrites dans [Aide en anglais ou en français](#help-language).

### `GET /sts/v1/trust-policy.json`

Renvoyer le fichier de schéma JSON contenu dans le bundle chargé, à l'emplacement `/data/sts/v1/trust-policy.json`. Le broker republie ces octets sans les interpréter : ce point de terminaison reflète donc le schéma fourni par le bundle Rego de l'opérateur. Il dépend d'un bundle activé qui embarque le document de schéma et renvoie `503` si l'intégration des bundles est désactivée ou si le fichier de schéma est absent. `HEAD` renvoie le même statut et les mêmes en-têtes sans le corps, ce qui permet à un éditeur de vérifier l'`ETag` sans télécharger le schéma.

La plupart des utilisateurs n'ont pas besoin de ce point de terminaison. Le schéma de politique de confiance du projet est publié sous forme de fichier statique, sans broker ni authentification : consultez [Schéma des politiques de confiance]({{< relref "/reference/policy-schema" >}}). Utilisez ce point de terminaison lorsqu'un déploiement a personnalisé le schéma dans son bundle et que les éditeurs doivent suivre cette version personnalisée.

## Révocation de jeton

Les jetons émis par github-sts sont des jetons d'installation GitHub App standard et peuvent être révoqués directement via l'API GitHub :

```bash
curl -X DELETE https://api.github.com/installation/token \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -H "Accept: application/vnd.github+json"
# 204 = révoqué, 401/404 = déjà expiré
```

Ou via le client Go :

```go
err := client.RevokeToken(ctx, token, "https://api.github.com")
```

Lorsque vous utilisez la `github-sts-action`, le jeton est révoqué automatiquement à la fin du job. Consultez [Cycle de vie du job]({{< relref "/integrations/github-action/job-lifecycle" >}}) pour plus de détails.

## Santé et préparation

| Point de terminaison | Méthode | Succès | Échec |
|---|---|---|---|
| `/health` | `GET` | `200` avec l'état de vivacité, la posture de sécurité et l'état des bundles configurés | `401` lorsque l'authentification de santé est configurée et que le jeton Bearer est absent ou incorrect |
| `/ready` | `GET` | `200` `{"ready":true}` | `503` `{"ready":false}` |
| `/metrics` | `GET` | Format texte Prometheus | `401` lorsque l'authentification des métriques est configurée et que le jeton Bearer est absent ou incorrect |

`/health` est une sonde de vivacité. Lorsque l'authentification est désactivée
ou satisfaite, il renvoie `200` tant que le processus est en marche. Définissez
`health.auth_token` ou
`GITHUBSTS_HEALTH_AUTH_TOKEN` pour exiger un en-tête
`Authorization: Bearer <token>`. Un jeton absent ou incorrect renvoie `401`
avec `{"error":"unauthorized"}` et
`WWW-Authenticate: Bearer realm="health"`. Lorsque aucun de ces paramètres ne
fournit de jeton, `/health` reste sans authentification. `/ready` reste sans
authentification.

Après avoir démarré github-sts avec `GITHUBSTS_HEALTH_AUTH_TOKEN`, vérifiez le
comportement depuis le même hôte :

```bash
export GITHUBSTS_HEALTH_AUTH_TOKEN="remplacer-par-le-secret-configuré"

curl -o /dev/null -s -w '%{http_code}\n' http://127.0.0.1:8080/health
# 401

curl -o /dev/null -s -w '%{http_code}\n' \
  -H "Authorization: Bearer $GITHUBSTS_HEALTH_AUTH_TOKEN" \
  http://127.0.0.1:8080/health
# 200
```

Utilisez HTTPS chaque fois que le jeton Bearer transite sur un réseau.
L'exemple en boucle locale utilise HTTP uniquement pour la vérification locale.

`/ready` renvoie `200` avec `{"ready":true}` une fois que le serveur est en
service et `503` avec `{"ready":false}` tant qu'il ne l'est pas. La préparation
n'est pas conditionnée par l'accessibilité de l'API GitHub ; la sonde
d'accessibilité ne fait que mettre à jour la métrique
`githubsts_github_reachable`.

## Bibliothèque cliente Go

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

`NewAppTokenProvider(appID int64, pemData []byte, owner, apiURL string, opts ...Option)` renvoie `(*AppTokenProvider, error)` ; sa méthode `Token(ctx context.Context) (string, error)` émet un jeton. `STSTokenProvider` est une simple structure avec une méthode `Token(ctx)` (il n'y a pas de constructeur). `client.DefaultSATokenPath` vaut `/var/run/secrets/tokens/github-sts-token`.

> **Le mode App direct n'est pas limité.** `NewAppTokenProvider` appelle GitHub avec la clé privée de l'App et sans politique de confiance : son jeton porte donc toutes les permissions que détient l'installation, sur tous les dépôts où l'App est installée. Utilisez `STSTokenProvider` pour un jeton limité à un seul dépôt et aux permissions de la politique de confiance.

Quand github-sts refuse l'échange, `STSTokenProvider.Token` renvoie une `*client.ExchangeError`. Basez votre logique sur son `Code` et transmettez son `TraceID` à un opérateur, qui trouve la raison complète dans le journal du serveur. Elle ne contient que ce que la [réponse d'erreur](#error-responses) contient déjà, et n'expose donc rien de plus à l'appelant.

```go
token, err := stsProvider.Token(ctx)
var exchangeErr *client.ExchangeError
if errors.As(err, &exchangeErr) && exchangeErr.Code == "replay_detected" {
    // Le jeton de compte de service a déjà servi : attendez-en un nouveau.
}
```

`ExchangeError.Help` contient l'objet `help` de la réponse, indexé par langue. Définissez `AcceptLanguage` sur le fournisseur pour le lire en français ou dans les deux langues ; la valeur est envoyée dans l'en-tête `Accept-Language`, selon les règles décrites dans [Aide en anglais ou en français](#help-language) :

```go
stsProvider.AcceptLanguage = "en, fr"
if _, err := stsProvider.Token(ctx); errors.As(err, &exchangeErr) {
    log.Printf("%v\n%s\n%s", err, exchangeErr.Help["en"], exchangeErr.Help["fr"])
}
```

Le client se trouve dans [`client/`](https://github.com/Depthmark/github-sts/tree/main/client) et est importable en tant que `github.com/depthmark/github-sts/client`.
