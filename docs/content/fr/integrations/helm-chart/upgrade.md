---
title: Mise à niveau
description: Déployez une nouvelle version de chart ou d'image, comprenez ce qui déclenche un redémarrage de pod, et revenez en arrière si nécessaire.
weight: 7
translationKey: helm-chart-upgrade
translationStatus: pending-review
---

## Mettre à niveau le chart

```bash
helm upgrade github-sts oci://ghcr.io/depthmark/charts/github-sts \
  --namespace github-sts \
  --version {{< version >}} \
  --values values.yaml
```

Deux habitudes rendent l'opération sûre.

Passez `--values` à chaque mise à niveau. Helm ne reprend pas les valeurs de la release précédente sans `--reuse-values`, et mélanger les deux approches d'une mise à niveau à l'autre est la façon la plus courante de voir un réglage revenir silencieusement à sa valeur par défaut. Gardez le fichier de valeurs sous gestion de version et traitez-le comme la source de vérité.

Passez `--version` à chaque mise à niveau. Sans ce drapeau, Helm résout ce qui est le plus récent dans le registre à cet instant, ce qui fait dépendre la version déployée du moment où la commande a été lancée.

Relisez le changement avant de l'appliquer :

```bash
helm diff upgrade github-sts oci://ghcr.io/depthmark/charts/github-sts \
  --namespace github-sts --version {{< version >}} --values values.yaml
```

`helm diff` est le greffon [helm-diff](https://github.com/databus23/helm-diff). À défaut, `helm template ... | kubectl diff -f -` en fait l'essentiel.

## Les valeurs sont vérifiées par un schéma

Le chart fournit un `values.schema.json`, et Helm y confronte vos valeurs à chaque `lint`, `template`, `install` et `upgrade`, avant toute génération. Un fichier de valeurs qui s'installait auparavant peut désormais être refusé, car les cas suivants étaient ignorés sans un mot :

- **Une clé que le chart ne connaît pas**, comme `endpointAuth.metricToken` pour `endpointAuth.metricsToken`. Un réglage de sécurité mal orthographié laissait sa valeur par défaut en place, ici un `/metrics` non authentifié.
- **Une valeur du mauvais type**, comme `replicaCount: two`.
- **Une valeur hors de son ensemble fixe** : `logging.level` (quelle que soit la casse), `bundleEnforcement`, `jti.backend`, `image.pullPolicy` et `service.type`.
- **Un pool en `rotation.strategy: rate_limit_aware` alors que `metrics.rateLimitPoll.enabled` vaut false.** Ce pool routerait sur des lectures de quota issues des seuls appels GitHub de github-sts.

Les maps qui acceptent des clés arbitraires restent ouvertes : `global`, chaque map `annotations` et `labels`, `resources`, `nodeSelector`, `affinity`, les contextes de sécurité, les entrées de `bundles` et les blocs Prometheus `tlsConfig` et `bearerTokenSecret`.

Vérifiez vos valeurs avant la mise à niveau, avec la version du chart visée :

```bash
helm pull oci://ghcr.io/depthmark/charts/github-sts --version <nouvelle version> --untar
helm lint github-sts -f values.yaml
```

Chaque refus nomme la valeur, par exemple `at '/endpointAuth': additional properties 'metricToken' not allowed`. Corrigez la clé ou la valeur dans votre fichier de valeurs ; n'utilisez pas `--skip-schema-validation`, qui désactive tout le schéma, pas seulement la règle rencontrée.

## Les routes ne publient plus que `/sts/`

Les versions précédentes du chart donnaient à `ingress.hosts[].paths` la valeur par défaut `/` avec `pathType: Prefix`, et généraient la HTTPRoute avec une correspondance `PathPrefix` figée sur `/`. Dans les deux cas, `/health`, `/ready` et `/metrics` étaient publiés sur le nom d'hôte public à côté du point d'entrée d'échange. Les deux valent désormais `/sts/` par défaut.

La mise à niveau restreint la route, sauf si votre fichier de valeurs définit lui-même le chemin. Deux points à vérifier avant de la déployer :

- Tout ce qui, hors du cluster, appelle `/health`, `/ready` ou `/metrics` via la route, par exemple une sonde de disponibilité externe ou un Prometheus qui scrute à travers le répartiteur de charge, cesse de répondre. Déplacez-le dans le cluster, ou rajoutez le chemin explicitement.
- Un fichier de valeurs qui fixe `path: /` conserve la route large. La restreindre est une modification de valeurs, et [Réseau]({{< relref "networking" >}}) décrit ce que la route large expose.

`httproute.paths` est nouveau, et ne peut pas être vide : Gateway API interprète une règle sans correspondance comme correspondant à tous les chemins, le chart refuse donc de se générer plutôt que de tout publier.

## Le fichier d'audit est désactivé par défaut

Vérifiez deux points avant la mise à niveau si votre fichier de valeurs ne définit pas `audit.fileEnabled`. Sa valeur par défaut était `true`, avec un `emptyDir` de 100 Mio qu'un appelant sans jeton pouvait remplir jusqu'à ce que le kubelet évince le pod. Elle est désormais `false` : le chart ne génère plus de volume d'audit, et le flux d'audit va uniquement sur stdout, sur les lignes qui portent `"log_channel":"audit"`.

- **`logging.level` vaut `info` ou `debug`.** À `warn`, stdout perd la ligne d'audit de chaque échange réussi, et à `error` la plupart des refus aussi. Le fichier les conservait.
- **Rien chez vous ne lit le fichier ni ses trois champs supplémentaires.** Les lignes d'audit sur stdout ne contiennent ni `remote_ip`, ni `user_agent`, ni `jti`.

Pour garder le fichier, réactivez-le. Définir `audit.filePath` seul ne suffit pas :

```yaml
audit:
  fileEnabled: true
```

Le volume garde sa limite de 100 Mio, et donc le risque d'éviction. [Référence des valeurs]({{< relref "values#audit" >}}) indique quand il est acceptable.

## Migrer l'authentification du point d'entrée des métriques

`metrics.authToken` est obsolète. Il reste fonctionnel pendant la migration, mais ne le renseignez pas en même temps qu'`endpointAuth.metricsToken` ou qu'`endpointAuth.existingSecret` : le chart rejette ces deux combinaisons lors du rendu plutôt que d'abandonner la valeur obsolète sans avertissement.

Déplacez la valeur vers la nouvelle clé :

```yaml
endpointAuth:
  metricsToken: "remplacez-par-votre-jeton-de-metriques"
```

Avant ce changement, `metrics.authToken` était généré sous la forme `metrics.auth_token` dans le ConfigMap du serveur. Après la mise à niveau, le chart supprime `auth_token` du ConfigMap, écrit le jeton dans son Secret d'authentification et injecte `GITHUBSTS_METRICS_AUTH_TOKEN` depuis ce Secret. Cela s'applique aussi tant que l'ancienne valeur est encore utilisée.

Pour gérer le Secret hors de Helm, créez-le dans le namespace de la release avant la mise à niveau :

```bash
kubectl create secret generic github-sts-endpoint-auth \
  --namespace github-sts \
  --from-file=metrics-auth-token=/chemin/vers/jeton-metriques-protege \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl describe secret github-sts-endpoint-auth --namespace github-sts
```

Confirmez que `metrics-auth-token` figure dans la section `Data`, puis réglez `endpointAuth.existingSecret: github-sts-endpoint-auth` et `endpointAuth.metricsKey: metrics-auth-token`. Vérifiez-le de nouveau après la mise à niveau et après chaque rotation. Le Deployment rend les références au Secret et à la clé facultatives : un objet ou une clé manquants laissent donc le pod démarrer avec l'authentification des points d'entrée désactivée. Videz `endpointAuth.healthKey` lorsque ce Secret ne contient aucun jeton de santé, afin que le chart ne référence pas une clé absente. La sonde HTTP de vivacité par défaut ne peut pas non plus lire un Secret externe pour construire un en-tête `Authorization` : un jeton de santé externe exige donc `probes.mode: tcpSocket` tant que la sonde de vivacité est active, tandis qu'un Secret réservé aux métriques laisse la sonde en `httpGet`.

## Ce qui déclenche un redémarrage

Le template de pod porte `checksum/config`, une empreinte du ConfigMap généré. Tout changement d'une valeur côté serveur (un émetteur, une audience, un niveau de journalisation, un TTL de politique) modifie cette empreinte et fait rouler les pods. C'est délibéré : le serveur lit sa configuration au démarrage, donc une mise à jour du ConfigMap qui ne ferait pas rouler les pods laisserait le processus sur l'ancienne configuration sans aucun signal de cette divergence.

Le template de pod porte aussi `checksum/secret`. Modifier un jeton de point d'entrée en ligne change le Secret géré par le chart et fait rouler les pods. Modifier le contenu d'`endpointAuth.existingSecret` ne change pas cette somme de contrôle, et les variables d'environnement provenant d'un Secret sont résolues au démarrage du pod. Redémarrez le Deployment après la rotation d'un Secret externe d'authentification, ou configurez un dispositif de rechargement des Secrets.

En pratique, ce chart roule plus souvent qu'un chart classique. C'est aussi la raison pour laquelle `revisionHistoryLimit` vaut `5` par défaut.

Une mise à jour progressive draine pendant `terminationGracePeriodSeconds`, soit 30 secondes par défaut, et pendant le `server.shutdownTimeout` du serveur, soit 10 secondes par défaut. Les échanges en cours se terminent tant que la période de grâce reste confortablement supérieure au délai d'arrêt.

## Mettre à niveau l'image du serveur

`image.tag` suit l'`appVersion` du chart : une mise à niveau du chart embarque donc normalement l'image serveur correspondante. Ne surchargez l'image que pour faire évoluer les deux indépendamment :

```yaml
image:
  tag: "{{< version >}}"
```

Sur un cluster qui vérifie les images à l'admission, épinglez plutôt `image.digest` et laissez `tag` vide. Voir [Installation]({{< relref "installation" >}}).

Consultez [Compatibilité]({{< relref "/integrations/compatibility" >}}) avant d'éloigner l'image serveur de l'`appVersion` du chart. Cette page liste les combinaisons vérifiées de versions du serveur, du chart et de l'action.

## Clés privées refusées depuis la 0.2.0

Vérifiez les clés privées de vos GitHub Apps avant une mise à niveau qui fait passer le serveur d'une version plus ancienne à la 0.2.0 ou ultérieure. Le serveur s'arrête désormais au démarrage quand un fichier de clé privée :

- Contient une clé de moins de 2048 bits.
- Contient quoi que ce soit après la clé, comme une deuxième clé ou un certificat.

Les versions plus anciennes démarraient dans les deux cas. Le nouveau pod redémarre en boucle avec `invalid GitHub App private key` dans son journal, à côté de l'app et de l'instance auxquelles la clé appartient, et le déploiement se bloque pendant que les anciens pods continuent de servir.

Le fichier `.pem` généré par GitHub pour l'App passe les deux vérifications. Remettez ce fichier dans le Secret, ou générez une nouvelle clé, avec les étapes de la section suivante et avant la mise à niveau. Une app avec un `signer` n'a pas de fichier de clé : rien ne change pour elle.

## Changer la clé privée

Le chart monte la clé depuis un Secret qu'il ne possède pas : la rotation d'une clé est donc une opération en deux temps.

```bash
kubectl create secret generic github-sts-default-app \
  --namespace github-sts \
  --from-file=github-app-private-key=./new-key.pem \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl rollout restart deployment/github-sts --namespace github-sts
```

Mettre à jour le Secret ne redémarre rien, et le serveur conserve la clé lue au démarrage. C'est le redémarrage qui met la nouvelle clé en service. Générez la nouvelle clé dans GitHub et laissez les deux clés valides avant de supprimer l'ancienne, pour qu'un pod pas encore roulé continue de fonctionner.

## Déplacer les clés d'App dans un coffre de clés

Remplacer `existingSecret` par `signer` concerne toutes les apps de la release à la fois : le chart refuse une release qui mélange les deux, comme le serveur. [Installation]({{< relref "installation" >}}), section « Conserver les clés d'App dans Azure Key Vault », détaille le coffre, l'identité et les valeurs pour Azure Key Vault ; [Référence des valeurs]({{< relref "values#sign-in-vault-transit" >}}) le fait pour Vault Transit. Une même release peut utiliser les deux : les clés peuvent donc passer de l'un à l'autre une app à la fois.

L'image serveur doit connaître `signer` et `cloud_identities`, soit github-sts 0.1.3 ou ultérieure. Le chart refuse de rendre un `signer` sur son image par défaut tant que son `appVersion` est plus ancienne ; avec un `image.tag` ou un `image.digest` explicite plus ancien, le pod redémarre en boucle avec `field signer not found in type config.AppConfig`. Une identité `vault` exige la version 0.2.0 ou ultérieure selon les mêmes règles, et une image plus ancienne signale `field vault not found in type config.CloudIdentityConfig`. Ne revenez à un chart ou à une image aussi anciens qu'avec des valeurs sans entrée `vault`.

Un nouveau pod signe un premier JWT d'App avant de recevoir du trafic, et refuse de démarrer quand une clé ne peut pas signer : une identité ou un pare-feu défaillant bloque le déploiement sur son premier pod pendant que les anciens pods continuent de servir avec leurs PEM. Conservez les anciens Secrets jusqu'à ce que les nouveaux pods soient prêts : `helm rollback` restaure les entrées `existingSecret`, et ne fonctionne que tant que ces Secrets existent.

Une fois sur un coffre, faire tourner une clé revient à en importer une nouvelle version dans le coffre. Avec un `keyId` qui ne nomme pas de version, la signature suivante l'utilise, sans changement du chart ni redémarrage.

## Convertir une app en pool

Faire passer une entrée d'une seule GitHub App à `instances` remplace `appId` et `existingSecret` par une liste : c'est une modification d'entrée, pas un ajout.

```yaml
github:
  apps:
    checkout:
      instances:
        - name: checkout-1
          appId: "111111"          # l'App déjà utilisée par cette entrée
          existingSecret: github-sts-checkout-1
        - name: checkout-2
          appId: "222222"          # nouvellement enregistrée et installée
          existingSecret: github-sts-checkout-2
```

Trois points à connaître avant de l'appliquer.

L'image serveur doit gérer les pools, soit github-sts 0.1.1 ou ultérieure, ce que l'`appVersion` de ce chart épingle déjà. Une image plus ancienne rejette `instances:` et le pod redémarre en boucle avec `field instances not found in type config.AppConfig`, si bien qu'elle ne sert aucun échange. Seule une surcharge d'`image.tag` ou d'`image.digest` sous l'`appVersion` atteint cet état. Déplacez-la d'abord, vérifiez, puis changez les valeurs.

Enregistrer une deuxième GitHub App ne suffit pas : installez-la sur les mêmes dépôts, avec les mêmes permissions, que celle déjà en service. Le serveur considère les membres d'un pool comme interchangeables et ne vérifie pas qu'ils le sont.

Les métriques gagnent une étiquette `github_app_instance`. Toutes les séries GitHub App, de limitation de débit et d'accessibilité deviennent par instance, y compris pour les apps laissées à une seule App, qui compte comme un pool d'une instance. Les tableaux de bord et alertes qui agrègent ces séries ont besoin d'un `sum by (github_app)` ou équivalent avant la mise à niveau, sans quoi ils afficheront une série par instance. `githubsts_app_pool_exhausted_total` est le signal à alerter : il s'incrémente lorsque toutes les instances d'un pool ont échoué pour une même requête.

Gardez l'ancienne App installée tant que le pool n'a pas servi de trafic. Le retour arrière est un `helm rollback`, qui restaure l'entrée précédente et son montage, mais ne fonctionne que si l'App qu'elle nomme est encore installée.

## Revenir en arrière

```bash
helm history github-sts --namespace github-sts
helm rollback github-sts 3 --namespace github-sts
```

`revisionHistoryLimit` borne la profondeur atteignable par `kubectl rollout undo` au niveau des ReplicaSets. L'historique propre à Helm est distinct et borné par `--history-max` côté client : les deux ne s'accordent donc pas nécessairement sur la profondeur disponible.

Un retour arrière restaure le ConfigMap et le Secret d'authentification géré par le chart en même temps que le Deployment : il annule donc aussi bien un changement de configuration serveur ou de jeton en ligne qu'un changement d'image.

## Avant une mise à niveau en production

1. Lisez le [changelog](https://github.com/Depthmark/github-sts/blob/main/CHANGELOG.md) pour toutes les versions traversées, et l'[ancien changelog du chart](https://github.com/Depthmark/github-sts-helm/blob/main/charts/github-sts/CHANGELOG.md) pour les charts jusqu'à la version 0.2.2.
2. Vérifiez [Compatibilité]({{< relref "/integrations/compatibility" >}}) pour les versions de serveur et d'action que vous exploitez.
3. Comparez le rendu avec l'état du cluster.
4. Confirmez que `pdb.enabled` est vrai et que `replicaCount` dépasse 1, pour que le déploiement progressif ne puisse pas interrompre le service.
5. Mettez à niveau, puis lancez `helm test`.

## Suite

- [Versionnement]({{< relref "versioning" >}}) pour la façon dont les versions du chart sont produites
- [Référence des valeurs]({{< relref "values" >}}) pour les valeurs qu'une mise à niveau peut modifier
- [Mises à niveau]({{< relref "/operations/upgrades" >}}) pour les recommandations propres au serveur
