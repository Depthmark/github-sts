---
title: Référence des valeurs
description: Toutes les valeurs acceptées par le chart github-sts, avec leur valeur par défaut et leur effet sur les manifestes générés.
weight: 3
translationKey: helm-chart-values
translationStatus: pending-review
---

Cette page est le contrat de configuration du chart. Elle est vérifiée contre `deploy/helm/github-sts/values.yaml` à chaque pull request : une valeur présente ici existe dans le chart, et une valeur acceptée par le chart figure ici.

La plupart des valeurs qui configurent le *serveur* sont écrites dans le ConfigMap et lues par le processus depuis `/etc/github-sts/config.yaml`. Les jetons porteurs des points d'entrée font exception : le chart les stocke dans un Secret et les injecte par des variables d'environnement. Les valeurs qui configurent le *déploiement* n'affectent que les objets Kubernetes. Les tableaux le précisent lorsque la distinction compte.

<!-- values:begin -->

## GitHub Apps

Obligatoire. Un déploiement sans app configurée démarre, sert `/health` et rejette tous les échanges.

| Valeur | Défaut | Effet |
|---|---|---|
| `github.apps` | `{}` | Map associant un nom d'app à sa configuration. La clé de la map est le nom d'app envoyé par un client dans `app=`, et le répertoire depuis lequel une politique de confiance est lue. Chaque entrée est adossée à une seule GitHub App (`appId` avec `existingSecret` ou `signer`) ou à un pool de plusieurs (`instances`), et accepte facultativement `secretPrivateKeyKey`, `orgPolicyRepo`, `policyResolution` et `rotation`. |

Chaque entrée accepte les champs suivants :

<!-- values:pause -->

| Champ | Obligatoire | Effet |
|---|---|---|
| `appId` | `appId` ou `instances` | Identifiant numérique de la GitHub App. Écrit dans le ConfigMap sous forme d'entier. |
| `existingSecret` | Avec `appId`, `existingSecret` ou `signer` | Nom d'un Secret du namespace de la release contenant la clé privée de l'App. Le chart ne crée jamais ce Secret et aucune valeur n'accepte de matériel cryptographique. |
| `secretPrivateKeyKey` | Non | Clé à l'intérieur de ce Secret. Vaut `github-app-private-key` par défaut. Seule cette clé est projetée dans le pod. |
| `signer` | Avec `appId`, `existingSecret` ou `signer` | La clé de l'App conservée dans un coffre de clés, sous forme de `keyId`, et la `cloudIdentity` qui signe avec elle. Rien n'est monté pour elle. Voir [Signer dans Azure Key Vault](#signer-dans-azure-key-vault) et [Signer dans Vault Transit](#sign-in-vault-transit) ci-dessous. |
| `instances` | `appId` ou `instances` | Liste des GitHub Apps adossées à ce seul nom. Voir [Regrouper plusieurs GitHub Apps sous un seul nom](#regrouper-plusieurs-github-apps-sous-un-seul-nom) ci-dessous. Exclusif avec `appId`. |
| `rotation` | Non | Paramètres de sélection d'instance. Valide uniquement avec `instances` : le serveur le rejette sur une entrée à une seule App, et le chart aussi. |
| `orgPolicyRepo` | Non | Dépôt contenant les politiques de confiance au niveau de l'organisation, typiquement `.github`. Omettez-le pour ne résoudre les politiques que depuis le dépôt cible. |
| `policyResolution` | Non | Détermine quel dépôt l'emporte lorsque les deux contiennent une politique pour la même identité. Voir [Choisir quelle politique l'emporte en cas de collision](#choisir-quelle-politique-lemporte-en-cas-de-collision) ci-dessous. N'a de sens qu'avec `orgPolicyRepo`. |

<!-- values:resume -->

### Regrouper plusieurs GitHub Apps sous un seul nom

Une entrée adossée à `instances` répartit les échanges de ce nom d'app sur plusieurs GitHub Apps physiques, chacune disposant de son propre quota de limitation de débit principal. Les clients continuent d'envoyer le seul nom logique dans `app=` ; l'instance ayant servi une requête n'apparaît que dans l'étiquette de métrique `github_app_instance` et dans le journal d'audit. [Configuration]({{< relref "/reference/configuration" >}}) documente la façon dont le serveur sélectionne une instance et bascule vers une autre.

```yaml
github:
  apps:
    checkout:
      orgPolicyRepo: .github
      instances:
        - name: checkout-1
          appId: "111111"
          existingSecret: github-sts-checkout-1
        - name: checkout-2
          appId: "222222"
          existingSecret: github-sts-checkout-2
      rotation:
        strategy: round_robin
        maxAttempts: 2
```

Les apps en pool exigent une image serveur qui comprend `apps.<name>.instances`, soit github-sts 0.1.1 ou ultérieure, ce que l'`appVersion` de ce chart épingle déjà. Une image plus ancienne rejette la clé et le pod redémarre en boucle avec `field instances not found in type config.AppConfig` : vérifiez `image.tag` avant de convertir une entrée.

<!-- values:pause -->

Chaque entrée de `instances` accepte :

| Champ | Obligatoire | Effet |
|---|---|---|
| `appId` | Oui | Identifiant numérique de la GitHub App. Doit être unique au sein du pool ; le chart rejette un doublon. |
| `existingSecret` | `existingSecret` ou `signer` | Secret contenant la clé privée de cette instance. Plusieurs instances peuvent partager un Secret tant que leurs `appId` diffèrent. |
| `secretPrivateKeyKey` | Non | Clé à l'intérieur de ce Secret. Vaut `github-app-private-key` par défaut. |
| `signer` | `existingSecret` ou `signer` | La clé de cette instance conservée dans un coffre de clés, sous forme de `keyId`, et la `cloudIdentity` qui signe avec elle. |
| `name` | Non | Étiquette de cette instance dans les métriques et les événements d'audit. Vaut `appId` par défaut. Elle devient une valeur d'étiquette Prometheus : 100 caractères au maximum, pris dans `[a-zA-Z0-9._/-]`. |

Et `rotation` accepte :

| Champ | Défaut | Effet |
|---|---|---|
| `strategy` | `round_robin` | `round_robin` ou `rate_limit_aware`. Avec `rate_limit_aware`, chaque requête place en fin d'ordre tout membre dont l'installation pour l'organisation demandée est connue pour être sous `minRemainingPct`, ou à court de requêtes ; ce membre est tout de même essayé quand tous les autres échouent. Ses lectures viennent du sondeur de limite de débit (`metrics.rateLimitPoll`) et des appels GitHub de github-sts lui-même : elles peuvent être en retard sur un épuisement rapide, et le basculement sur une réponse de limite de débit reste le filet de sécurité. |
| `minRemainingPct` | non défini | `rate_limit_aware` uniquement, dans `[0, 100)`. Non défini ou `0`, seul un membre sans requête restante est placé en fin d'ordre. |
| `maxAttempts` | non défini | Nombre maximal d'instances qu'une requête essaie avant d'échouer. Laissé non défini, le serveur le fixe à la taille du pool, plafonnée à 3. |

<!-- values:resume -->

Toutes les instances d'un pool doivent être installées avec les mêmes permissions et le même accès aux dépôts. Le serveur considère les membres d'un pool comme interchangeables et ne vérifie pas qu'ils le sont : une instance mal configurée se manifeste par des réponses `422` intermittentes, sur la fraction des requêtes qui lui parviennent.

### Choisir quelle politique l'emporte en cas de collision

Avec `orgPolicyRepo` défini, une identité peut être déclarée deux fois : une fois dans le dépôt à l'origine de la requête, une fois dans le dépôt de politiques de l'organisation. `policyResolution` détermine laquelle le serveur lit.

<!-- values:pause -->

| Mode | Effet |
|---|---|
| `org_first` | Lit d'abord le dépôt de l'organisation, puis se rabat sur le dépôt à l'origine de la requête. L'organisation l'emporte en cas de collision. C'est la valeur par défaut dès que `orgPolicyRepo` est défini, et le bon choix pour un dépôt de politiques central faisant autorité. |
| `repo_first` | Lit d'abord le dépôt à l'origine de la requête, puis se rabat sur celui de l'organisation. Le dépôt l'emporte en cas de collision : son propriétaire peut donc contourner la politique centrale. Comportement historique, conservé pour compatibilité. |
| `org_only` | Ne lit que le dépôt de l'organisation. Le dépôt à l'origine de la requête n'est jamais consulté, ce qui interdit purement et simplement les politiques en libre-service. |

<!-- values:resume -->

`org_first` et `org_only` lisent tous deux le dépôt de l'organisation : le chart rejette donc l'un comme l'autre sur une entrée sans `orgPolicyRepo`, plutôt que de laisser le serveur échouer sur le même contrôle au démarrage. `repo_first` est accepté sans `orgPolicyRepo`, mais reste sans effet : sans dépôt d'organisation vers lequel se rabattre, seul le dépôt à l'origine de la requête peut être consulté.

```yaml
github:
  apps:
    release:
      appId: "12345"
      existingSecret: github-sts-release
      orgPolicyRepo: .github
      policyResolution: org_only
```

Laisser `policyResolution` non défini n'écrit aucune clé `policy_resolution` : le serveur applique alors sa propre valeur par défaut. [Politiques de confiance]({{< relref "/concepts/trust-policies" >}}) détaille ce que chaque mode implique pour les auteurs de politiques.

### Signer dans Azure Key Vault

Gardez la clé privée de l'App hors du pod : désignez avec `signer`, sur une entrée ou une instance de pool, une clé conservée dans Azure Key Vault plutôt qu'un Secret. github-sts envoie au coffre un condensé SHA-256 et reçoit la signature du JWT de l'App, et le chart ne monte aucune clé dans le pod : un pod, un ConfigMap ou un disque de nœud dérobé ne livre aucune clé d'App. Chaque `signer` désigne l'[identité cloud](#identités-cloud) qui signe avec sa clé.

```yaml
cloudIdentities:
  vault-one:
    azure:
      clientId: 00000000-0000-0000-0000-000000000001
      tenantId: 00000000-0000-0000-0000-000000000003
github:
  apps:
    default:
      appId: "123456"
      signer:
        cloudIdentity: vault-one
        keyId: https://myvault.vault.azure.net/keys/github-app-default
```

<!-- values:pause -->

| Champ | Obligatoire | Effet |
|---|---|---|
| `cloudIdentity` | Oui | Nom de l'entrée de `cloudIdentities` qui signe avec cette clé. Son cloud choisit le fournisseur. Le chart échoue au rendu sur un nom qui n'est pas défini. |
| `keyId` | Oui | L'identifiant de la clé tel qu'Azure l'affiche, `https://<vault>.vault.azure.net/keys/<name>`, suivi facultativement de `/<version>`. Sans version, github-sts signe avec la version courante de la clé : importer une nouvelle version effectue la rotation de la clé sans modifier le chart. |

<!-- values:resume -->

Une release utilise un seul type de source de clé. Chaque instance de chaque app a un `signer`, ou chacune a un `existingSecret`, et le chart refuse un mélange comme le serveur le fait au démarrage. Rien ne bascule d'un type à l'autre.

`signer` exige une image github-sts qui connaît `cloud_identities`, 0.1.3 ou ultérieure. Le chart refuse de rendre un `signer` sur son image par défaut tant que son `appVersion` est plus ancienne. Un `image.tag` ou un `image.digest` explicite relève de votre choix d'image et n'est pas vérifié : une image plus ancienne rejette la clé au démarrage, et le pod redémarre en boucle avec `field signer not found in type config.AppConfig`. [Configuration]({{< relref "/reference/configuration#signer" >}}) couvre l'import de la clé et le rôle dont chaque identité a besoin.

### Signer dans Vault Transit {#sign-in-vault-transit}

Conservez la clé privée de l'App dans le moteur de secrets Transit de HashiCorp Vault : donnez à l'identité cloud un bloc `vault`, et désignez la clé par son chemin. github-sts se connecte à Vault avec un jeton de ServiceAccount que le chart projette : aucun jeton Vault n'est configuré.

```yaml
cloudIdentities:
  transit-one:
    vault:
      address: https://vault.stsexample.com:8200
      authMount: kubernetes
      role: github-sts
      audience: vault
      # Uniquement pour un Vault derrière une autorité de certification privée.
      caCertFile: /etc/vault-ca/ca.crt
github:
  apps:
    default:
      appId: "123456"
      signer:
        cloudIdentity: transit-one
        keyId: transit/keys/github-app-default
extraVolumes:
  - name: vault-ca
    configMap:
      name: vault-ca
extraVolumeMounts:
  - name: vault-ca
    mountPath: /etc/vault-ca
    readOnly: true
```

<!-- values:pause -->

| Champ | Requis | Effet |
|---|---|---|
| `vault.address` | Oui | L'URL `https` de Vault, un hôte et un port facultatif. Le chart refuse `http`, qui enverrait le jeton de ServiceAccount et le jeton Vault en clair. |
| `vault.authMount` | Oui | Le chemin où la méthode d'authentification Kubernetes de Vault est montée, sans le préfixe `auth/`. |
| `vault.role` | Oui | Le rôle d'authentification Kubernetes qui lie le ServiceAccount de la release. |
| `vault.audience` | Oui | L'audience que le rôle attend. Le chart projette un jeton pour elle seule : le serveur d'API Kubernetes refuse ce jeton, et un rôle Vault qui attend une autre audience aussi. Donnez à chaque Vault sa propre audience pour empêcher l'un de rejouer le jeton auprès d'un autre. |
| `vault.caCertFile` | Non | Le chemin, dans le pod, de l'autorité de certification qui a signé le certificat de Vault. Montez le fichier avec `extraVolumes` et `extraVolumeMounts`. Sans valeur, github-sts fait confiance aux racines du système. |
| `signer.keyId` | Oui | Le chemin de la clé Transit, `<mount>/keys/<name>`. github-sts signe avec la dernière version de la clé : importer une nouvelle version effectue la rotation de la clé sans modifier le chart. |

<!-- values:resume -->

[Configuration]({{< relref "/reference/configuration#vault-transit" >}}) donne les commandes qui importent la clé et créent la politique et le rôle. Passez sa dernière étape : le chart projette le jeton. Les notes d'installation affichent le ServiceAccount et le namespace que chaque rôle doit lier, et les chemins de signature que sa politique doit autoriser.

Une entrée `vault` exige github-sts 0.2.0 ou ultérieure. Le chart refuse d'en rendre une sur son image par défaut tant que son `appVersion` est plus ancienne. Un `image.tag` ou un `image.digest` explicite plus ancien n'est pas vérifié, et le pod redémarre en boucle avec `field vault not found in type config.CloudIdentityConfig`.

## Identités cloud

Lu uniquement quand un `signer` désigne une entrée ; jusque-là, le chart n'en rend rien dans le pod. Chaque entrée contient un seul bloc, `azure` ou `vault`, et une même release peut signer sous des identités des deux.

Une entrée `azure` est une identité managée affectée par l'utilisateur, et une même release peut signer sous plusieurs, par exemple une par coffre, chacune ne détenant la permission `sign` que sur ses propres clés. Une identité ne signe que dans les coffres de son propre `tenantId` : Key Vault demande un jeton dans le locataire du coffre, et github-sts ne demande de jetons que dans celui de l'identité, si bien qu'une clé dans le coffre d'un autre locataire arrête le pod au démarrage avec une erreur qui le dit. Pour un tel coffre, créez l'identité dans le locataire de ce coffre.

| Valeur | Défaut | Effet |
|---|---|---|
| `cloudIdentities` | `{}` | Map du nom d'identité vers l'identité. Une entrée `azure` contient `clientId` et `tenantId`, deux GUID obligatoires, les valeurs qu'affiche la ressource Azure de l'identité. Une entrée `vault` contient les champs décrits dans [Signer dans Vault Transit](#sign-in-vault-transit). Le chart échoue au rendu sur un champ mal formé, sur une entrée qui a les deux blocs et sur une entrée qu'aucun `signer` ne désigne, comme le serveur refuserait chacun au démarrage. |

github-sts s'authentifie uniquement par identité de charge de travail : aucun secret Azure ni jeton Vault n'est configuré. Pour les entrées `azure`, le chart projette un seul jeton de ServiceAccount pour l'audience `api://AzureADTokenExchange` dans `/var/run/secrets/github-sts-azure/token` et définit `AZURE_FEDERATED_TOKEN_FILE` ; Microsoft Entra ID échange ce jeton contre l'identité que désigne chaque clé. Aucun webhook n'est nécessaire : les mêmes valeurs fonctionnent sur tout cluster dont Entra ID peut lire l'émetteur de comptes de service. L'identifiant fédéré de chaque identité nomme cet émetteur, le subject `system:serviceaccount:<namespace>:<serviceAccount>` du ServiceAccount sous lequel tourne le pod, et l'audience ci-dessus ; les notes d'installation affichent le subject à enregistrer.

Pour les entrées `vault`, le chart projette un jeton par entrée, pour l'`audience` de cette entrée, dans `/var/run/secrets/github-sts-vault/<name>/token`. Le nom de l'entrée y est un répertoire : le chart refuse donc un nom qui contient un `/` ou commence par un point. Chaque jeton dure une heure ; le kubelet le renouvelle, et github-sts relit le fichier à chaque connexion.

Le pod peut signer sous toute identité qui fait confiance à son ServiceAccount. Des identités distinctes séparent les octrois et les journaux d'audit par coffre ; pour isoler les Apps les unes des autres, exécutez des releases distinctes.

## Identité de la release

| Valeur | Défaut | Effet |
|---|---|---|
| `nameOverride` | `""` | Remplace le nom du chart dans `app.kubernetes.io/name` et dans les noms d'objets générés. |
| `fullnameOverride` | `""` | Remplace purement et simplement le nom d'objet généré. À utiliser lorsque le nom de release produirait un préfixe malcommode. |
| `commonLabels` | `{}` | Labels fusionnés dans chaque objet généré par le chart. Utile pour des labels de propriété ou d'imputation de coûts. |
| `podAnnotations` | `{}` | Annotations ajoutées au template de pod, en plus de l'annotation `checksum/config` déjà posée par le chart. |
| `podLabels` | `{}` | Labels ajoutés au template de pod. Les labels de sélecteur ne sont pas affectés : en ajouter un ici n'orpheline pas les pods en cours d'exécution. |

## Image

| Valeur | Défaut | Effet |
|---|---|---|
| `image.registry` | `"ghcr.io"` | Hôte du registre, concaténé à `repository` par une barre oblique. |
| `image.repository` | `"depthmark/github-sts"` | Chemin de l'image dans le registre. |
| `image.tag` | `""` | Tag de l'image. Vide signifie l'`appVersion` du chart, c'est-à-dire la version contre laquelle le chart a été testé. Ignoré si `digest` est renseigné. |
| `image.digest` | `""` | Digest sous la forme `sha256:<hex>`. Renseigné, le chart génère `repository@digest`, ce dont attestent les vérifications à l'admission par cosign, Kyverno ou policy-controller. Un tag peut être déplacé par quiconque peut pousser ; un digest, non. |
| `image.pullPolicy` | `"IfNotPresent"` | Politique de tirage du kubelet. Avec un tirage par digest, le kubelet considère la référence comme immuable et ne retire pas l'image, quelle que soit cette valeur. |
| `imagePullSecrets` | `[]` | Liste d'entrées `name` pour tirer depuis un registre privé. |

## Charge de travail

| Valeur | Défaut | Effet |
|---|---|---|
| `replicaCount` | `1` | Nombre de réplicas, lorsque `autoscaling.enabled` est faux. La valeur 1 préserve la protection anti-rejeu du `jti.backend` en mémoire : avec plusieurs pods, un jeton déjà utilisé fonctionne à nouveau sur les autres. Passez à l'échelle avec `jti.backend: redis`. |
| `revisionHistoryLimit` | `5` | Anciens ReplicaSets conservés pour `kubectl rollout undo`. Chaque changement de configuration fait rouler les pods, puisque le template de pod porte une somme de contrôle du ConfigMap : l'historique s'accumule donc plus vite que dans un chart classique. `0` désactive le retour arrière. |
| `terminationGracePeriodSeconds` | `30` | Secondes entre SIGTERM et SIGKILL. Doit dépasser `server.shutdownTimeout` plus le temps de drain des sondes, sinon les échanges en cours sont coupés pendant une mise à jour progressive. |
| `resources` | `{}` | Demandes et limites du conteneur. Vide signifie sans borne, ce qui place le pod dans la classe de QoS `BestEffort`, première évincée. Renseignez les deux en production. |
| `nodeSelector` | `{}` | Sélecteur de labels de nœuds pour l'ordonnancement. |
| `tolerations` | `[]` | Tolérances aux taints pour l'ordonnancement. |
| `affinity` | `{}` | Règles d'affinité et d'anti-affinité. |
| `topologySpreadConstraints` | `[]` | Contraintes de répartition. À combiner avec un `replicaCount` supérieur à 1 pour éviter que tous les réplicas partagent un nœud ou une zone. |
| `extraEnv` | `[]` | Variables d'environnement supplémentaires du conteneur, au format `EnvVar`. Le chart pose déjà `GITHUBSTS_CONFIG_PATH`. |
| `extraVolumes` | `[]` | Volumes supplémentaires du pod. |
| `extraVolumeMounts` | `[]` | Montages supplémentaires du conteneur. Le système de fichiers racine est en lecture seule : tout chemin où le processus doit écrire exige un volume ici. |

## Disponibilité

| Valeur | Défaut | Effet |
|---|---|---|
| `pdb.enabled` | `true` | Génère un PodDisruptionBudget, pour qu'un drain de nœud ne puisse pas évincer tous les réplicas à la fois. |
| `pdb.minAvailable` | `1` | Réplicas devant rester disponibles pendant une interruption volontaire. Mutuellement exclusif avec `maxUnavailable`. |
| `pdb.maxUnavailable` | `null` | Réplicas pouvant être indisponibles pendant une interruption volontaire. Renseignez celui-ci ou `minAvailable`, jamais les deux. |
| `autoscaling.enabled` | `false` | Génère un HorizontalPodAutoscaler et retire `replicas` du Deployment, confiant le nombre de réplicas au HPA. |
| `autoscaling.minReplicas` | `2` | Borne inférieure du HPA. |
| `autoscaling.maxReplicas` | `10` | Borne supérieure du HPA. |
| `autoscaling.targetCPUUtilizationPercentage` | `80` | Cible d'utilisation CPU. Exige une demande CPU dans `resources`, l'utilisation étant un pourcentage de la demande. |
| `autoscaling.behavior` | `{}` | Bloc `behavior` de `autoscaling/v2`. Permet de ralentir la réduction d'échelle ou de plafonner la montée, afin qu'une rafale d'échanges ne multiplie pas les réplicas plus vite que ne l'autorise la limite de débit de GitHub. |

## Sondes

Les trois sondes interrogent le port du conteneur. La sonde de vivacité utilise `/health` ; les sondes de disponibilité et de démarrage utilisent `/ready`. Le transport suit `probes.mode` ci-dessous.

| Valeur | Défaut | Effet |
|---|---|---|
| `probes.mode` | `"auto"` | Transport des sondes. `auto` utilise `httpGet`, en HTTPS lorsque `tls.enabled` est actif, et `tcpSocket` lorsque `tls.clientAuth.enabled` est actif. `httpGet` et `tcpSocket` en imposent un. Une sonde `tcpSocket` prouve seulement que le port accepte les connexions : la forcer masque un serveur qui n'est pas prêt. |
| `probes.startup.enabled` | `false` | Ajoute une sonde de démarrage. Tant qu'elle s'exécute, les sondes de vivacité et de disponibilité sont suspendues, ce qui évite qu'un démarrage à froid lent déclenche une boucle de redémarrage. À activer lorsque la récupération des JWKS ou la restauration d'un grand cache de JTI peut dépasser le budget de vivacité. |
| `probes.startup.initialDelaySeconds` | `0` | Délai avant la première tentative de démarrage. Généralement 0, le seuil fournissant déjà le budget. |
| `probes.startup.periodSeconds` | `5` | Secondes entre deux tentatives de démarrage. |
| `probes.startup.timeoutSeconds` | `3` | Délai maximal par tentative. |
| `probes.startup.failureThreshold` | `30` | Tentatives avant que le kubelet redémarre le conteneur. Le temps de démarrage maximal vaut `failureThreshold * periodSeconds`, soit 150 secondes par défaut. |
| `probes.liveness.enabled` | `true` | Ajoute une sonde de vivacité sur `/health`. Un échec redémarre le conteneur. |
| `probes.liveness.initialDelaySeconds` | `10` | Délai avant la première tentative de vivacité. |
| `probes.liveness.periodSeconds` | `30` | Secondes entre deux tentatives de vivacité. |
| `probes.liveness.timeoutSeconds` | `3` | Délai maximal par tentative. |
| `probes.liveness.failureThreshold` | `3` | Échecs consécutifs avant redémarrage. |
| `probes.readiness.enabled` | `true` | Ajoute une sonde de disponibilité sur `/ready`. Un échec retire le pod des endpoints du Service sans le redémarrer. |
| `probes.readiness.initialDelaySeconds` | `5` | Délai avant la première tentative de disponibilité. |
| `probes.readiness.periodSeconds` | `10` | Secondes entre deux tentatives de disponibilité. |
| `probes.readiness.timeoutSeconds` | `3` | Délai maximal par tentative. |
| `probes.readiness.failureThreshold` | `3` | Échecs consécutifs avant que le pod quitte la liste des endpoints. |

## Contexte de sécurité et identité

Les valeurs par défaut satisfont le profil `restricted` de Pod Security Admission. En affaiblir une est une décision délibérée, pas un réglage de performance.

| Valeur | Défaut | Effet |
|---|---|---|
| `podSecurityContext.runAsNonRoot` | `true` | Refuse de démarrer le pod si l'image se résout à l'UID 0. |
| `podSecurityContext.runAsUser` | `65534` | UID de tous les conteneurs du pod, correspondant à l'image distroless `nonroot`. |
| `podSecurityContext.runAsGroup` | `65534` | GID primaire, pour que le processus n'hérite d'aucune appartenance de groupe issue de l'image. Certaines images non-root livrent malgré tout `gid=0`. |
| `podSecurityContext.fsGroup` | `65534` | Groupe appliqué aux volumes montés. |
| `podSecurityContext.seccompProfile` | `{"type":"RuntimeDefault"}` | Profil seccomp au niveau du pod. |
| `securityContext.allowPrivilegeEscalation` | `false` | Empêche les binaires setuid d'élever leurs privilèges. |
| `securityContext.readOnlyRootFilesystem` | `true` | Rend le système de fichiers racine en lecture seule. Le chart monte des volumes `emptyDir` pour `/tmp` et, si `audit.fileEnabled` est vrai, pour le répertoire d'audit. |
| `securityContext.capabilities.drop` | `["ALL"]` | Capacités Linux retirées au conteneur. |
| `securityContext.seccompProfile` | `{"type":"RuntimeDefault"}` | Profil seccomp au niveau du conteneur, prioritaire sur celui du pod. |
| `serviceAccount.create` | `true` | Génère un ServiceAccount dédié plutôt que de réutiliser `default`. |
| `serviceAccount.name` | `""` | Nom du ServiceAccount. Vide signifie le nom d'objet généré si `create` est vrai, et `default` sinon. |
| `serviceAccount.annotations` | `{}` | Annotations du ServiceAccount, par exemple une liaison IRSA ou Workload Identity. |
| `serviceAccount.automountServiceAccountToken` | `false` | Désactivé par défaut : le serveur s'adresse à GitHub, jamais à l'API Kubernetes. Un jeton d'API projeté dans le pod serait donc du matériel d'authentification accessible sans usage légitime. |

## Service et routage

Voir [Réseau]({{< relref "networking" >}}) pour des exemples complets.

| Valeur | Défaut | Effet |
|---|---|---|
| `service.type` | `"ClusterIP"` | Type de Service. |
| `service.port` | `8080` | Port d'écoute du Service. |
| `service.targetPort` | `8080` | Port du conteneur. Également écrit dans le ConfigMap comme port d'écoute du serveur. |
| `service.appProtocol` | `""` | Valeur du champ `appProtocol` du port du Service. Vide signifie `https` lorsque `tls.enabled` est actif, et aucun champ sinon. |
| `service.annotations` | `{}` | Annotations du Service, par exemple pour un équilibreur de charge interne. |
| `ingress.enabled` | `false` | Génère un Ingress. |
| `ingress.className` | `""` | `ingressClassName` de l'Ingress. |
| `ingress.annotations` | `{}` | Annotations de l'Ingress, par exemple `cert-manager.io/cluster-issuer`. |
| `ingress.hosts` | hôte `github-sts.example.com`, chemin `/sts/` avec `pathType: Prefix` | Règles d'hôtes et de chemins. Remplacez l'hôte d'exemple avant d'activer l'Ingress. Le chemin par défaut ne publie que le point d'entrée d'échange ; `/` publie aussi `/health`, `/ready` et `/metrics`. |
| `ingress.tls` | `[]` | Blocs TLS. Un Ingress sans bloc TLS expose le point d'entrée d'échange en HTTP clair, ce qui laisse passer le jeton porteur OIDC en clair sur le réseau. |
| `httproute.enabled` | `false` | Génère une HTTPRoute Gateway API. Exige les CRD Gateway API. |
| `httproute.parentRefs` | `[]` | Gateways auxquelles la route se rattache. |
| `httproute.hostnames` | `[]` | Noms d'hôtes que la route reconnaît. |
| `httproute.paths` | chemin `/sts/` avec `type: PathPrefix` | Chemins que la route achemine. Restreints comme `ingress.hosts`. Ne peut pas être vide : Gateway API interprète une règle sans correspondance comme correspondant à tous les chemins, le chart refuse donc de se générer. |
| `httproute.port` | `8080` | Port du Service de destination vers lequel la route achemine. |
| `httproute.annotations` | `{}` | Annotations de la HTTPRoute. |

## TLS et mTLS

Désactivé par défaut : le pod sert du HTTP en clair et TLS se termine sur l'Ingress ou la Gateway. Voir [TLS et mTLS]({{< relref "tls" >}}) pour savoir quand déplacer la terminaison dans le pod et ce que cela change.

| Valeur | Défaut | Effet |
|---|---|---|
| `tls.enabled` | `false` | Sert HTTPS depuis le pod. Monte `existingSecret`, écrit `server.tls` dans le ConfigMap, renomme le port du conteneur et du Service en `https`, et pointe les sondes, les moniteurs et les hooks de test vers HTTPS. Exige une image serveur qui prend en charge `server.tls`. |
| `tls.existingSecret` | `""` | Secret contenant le certificat de service et sa clé. Obligatoire lorsque `tls.enabled` est vrai : sans lui le rendu échoue. Le chart ne le crée jamais et aucune valeur n'accepte de matériel cryptographique. |
| `tls.certKey` | `"tls.crt"` | Clé de ce Secret contenant la chaîne de certificats au format PEM. |
| `tls.keyKey` | `"tls.key"` | Clé de ce Secret contenant la clé privée au format PEM. |
| `tls.mountPath` | `"/etc/github-sts-tls"` | Emplacement de montage du matériel cryptographique. Un répertoire distinct par défaut, ce qui le tient à l'écart du montage de configuration `/etc/github-sts` et des montages de clés par app situés dessous. N'importe quel chemin que le conteneur n'utilise pas déjà convient. |
| `tls.minVersion` | `"1.2"` | Version TLS minimale acceptée, `"1.2"` ou `"1.3"`. Sous TLS 1.3, les suites ne sont plus configurables, et les clients qui ne parlent pas 1.3 sont rejetés, dont l'image BusyBox utilisée par défaut par les hooks de test. |
| `tls.cipherSuites` | `[]` | Liste d'autorisation de suites cryptographiques TLS 1.2, en noms IANA. Vide signifie les valeurs par défaut de Go : échange de clés ECDHE partout, AES-GCM et ChaCha20-Poly1305 préférés, AES-CBC avec un MAC SHA-1 encore accepté. La renseigner avec `minVersion: "1.3"` est rejeté : le chart fait alors échouer le rendu. |
| `tls.reloadInterval` | `""` | Intervalle de rechargement du certificat, en durée Go. Vide conserve le certificat lu au démarrage : un renouvellement ne prend effet qu'au redémarrage suivant. |
| `tls.clientAuth.enabled` | `false` | Exige et vérifie un certificat client sur chaque connexion, `/health`, `/ready` et `/metrics` compris. Les sondes basculent en `tcpSocket` et les hooks de test ne sont plus générés, car aucun des deux ne peut présenter de certificat. |
| `tls.clientAuth.existingSecret` | `""` | Secret contenant le bundle de CA clientes de confiance. Vide signifie `tls.existingSecret`, où cert-manager écrit `ca.crt` à côté du certificat de service. |
| `tls.clientAuth.caKey` | `"ca.crt"` | Clé de ce Secret contenant le bundle de CA au format PEM. |

## NetworkPolicy

Les deux familles de politiques sont désactivées par défaut. Activez celle qu'implémente votre CNI, ou les deux.

| Valeur | Défaut | Effet |
|---|---|---|
| `networkPolicy.allowKubeDns` | `true` | Ajoute une règle de sortie DNS sur UDP et TCP 53 aux familles de politiques activées. Sans elle, aucun nom d'hôte ne se résout et tous les échanges échouent. |
| `networkPolicy.native.enabled` | `false` | Génère une NetworkPolicy `networking.k8s.io/v1` avec `policyTypes: [Ingress, Egress]`. Tout ce qui n'est pas listé est refusé. |
| `networkPolicy.native.from` | `[]` | Pairs autorisés à joindre le port du Service. Une liste vide refuse toute entrée interne au cluster, ce qui bloque aussi `helm test`. |
| `networkPolicy.native.cidrs` | `[]` | Plages CIDR autorisées en sortie sur TCP 443. L'API native ne sait pas filtrer par nom d'hôte : les plages GitHub et JWKS doivent être listées et maintenues à la main. |
| `networkPolicy.native.extraIngress` | `[]` | Règles supplémentaires fusionnées dans la politique, au format `NetworkPolicyIngressRule`. |
| `networkPolicy.native.extraEgress` | `[]` | Règles supplémentaires fusionnées dans la politique, au format `NetworkPolicyEgressRule`. |
| `networkPolicy.cilium.enabled` | `false` | Génère une CiliumNetworkPolicy `cilium.io/v2`. Exige la CRD Cilium. |
| `networkPolicy.cilium.fromEndpoints` | `[]` | Sélecteurs d'endpoints autorisés à joindre le port du Service. |
| `networkPolicy.cilium.fqdns` | `[]` | Sélecteurs FQDN autorisés en sortie sur TCP 443, chacun étant une map `matchName` ou `matchPattern`. |
| `networkPolicy.cilium.deriveJwksHostsFromIssuers` | `true` | Ajoute à la liste d'autorisation FQDN l'hôte de chaque entrée de `oidc.allowedIssuers` et chaque hôte listé dans `oidc.trustedJwksHosts`, pour qu'ajouter un émetteur ne casse pas silencieusement la récupération de ses clés. Désactivez pour gérer `fqdns` à la main. |
| `networkPolicy.cilium.deriveSignerHosts` | `true` | Autorise la sortie vers chaque coffre où un `signer` signe : pour Azure, l'hôte de chaque `keyId` et `login.microsoftonline.com` en TCP 443 ; pour Vault, l'hôte et le port de l'`address` de l'identité. Un Vault qui tourne dans ce cluster exige plutôt une règle `extraEgress`. github-sts refuse de démarrer quand une clé ne peut pas signer : un coffre injoignable bloque donc le déploiement. Désactivez pour gérer `fqdns` et `extraEgress` à la main. |
| `networkPolicy.cilium.extraIngress` | `[]` | Règles d'entrée supplémentaires fusionnées dans la politique. |
| `networkPolicy.cilium.extraEgress` | `[]` | Règles de sortie supplémentaires fusionnées dans la politique. |

## Serveur et journalisation

| Valeur | Défaut | Effet |
|---|---|---|
| `server.shutdownTimeout` | `"10s"` | Budget d'arrêt gracieux, sous forme de durée Go. Doit rester inférieur à `terminationGracePeriodSeconds`. |
| `server.trustForwardedHeaders` | `false` | Lit l'IP du client depuis `X-Forwarded-For`. N'activez que derrière un proxy qui réécrit cet en-tête : sur un serveur joignable directement, un en-tête de confiance permet à l'appelant de forger l'IP sur laquelle s'appuient la limitation de débit et les enregistrements d'audit. |
| `logging.level` | `"info"` | Niveau de journalisation applicatif : debug, info, warn ou error. |
| `logging.suppressHealthLogs` | `true` | Supprime les lignes d'accès pour `/health`, `/ready` et `/metrics`, qui sinon saturent le journal au rythme des sondes. |

## Politique de confiance et OIDC

| Valeur | Défaut | Effet |
|---|---|---|
| `policy.basePath` | `".github/sts"` | Répertoire du dépôt cible contenant les politiques de confiance. Une politique se résout en `{basePath}/{app}/{identity}.sts.yaml`. |
| `policy.cacheTtl` | `"60s"` | Durée de réutilisation d'une politique récupérée. Une valeur élevée réduit les appels à l'API GitHub ; une valeur basse raccourcit la fenêtre pendant laquelle une politique révoquée reste honorée. |
| `oidc.allowedIssuers` | `["https://token.actions.githubusercontent.com"]` | Émetteurs dont les jetons sont acceptés. Un jeton dont l'`iss` n'est pas listé est rejeté avant tout chargement de politique. Gardez cette liste aussi courte que le déploiement le permet. |
| `oidc.requireImmutableSubjectClaims` | `true` | Exige que les jetons GitHub.com Actions portent les identifiants immuables du propriétaire et du dépôt dans `sub` (`repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:...`). C'est déjà la valeur par défaut du broker : rendre la clé ne change donc rien tant que vous ne la désactivez pas. Elle ne régit que le format de `sub` : les revendications signées `repository_id` et `repository_owner_id` restent obligatoires pour tout jeton GitHub.com. Elle ne décrit que l'émetteur par défaut : un émetteur de `oidc.githubIssuers` exige toujours le sujet immuable, et les autres émetteurs ne sont pas concernés. Les dépôts créés avant le 2026-07-15 conservent le sujet par nom seul jusqu'à ce qu'ils y adhèrent via le réglage OIDC d'Actions ou l'API REST, et sont rejetés avec `github_identity_immutable_subject_required` d'ici là. Ne la désactivez qu'en posture de migration temporaire — le sujet par nom seul est vulnérable à la réutilisation d'un espace de noms de dépôt — et surveillez la jauge `githubsts_oidc_immutable_subject_claims_required`, qui tombe à 0. |
| `oidc.githubIssuers` | `[]` | Émetteurs d'entreprise GitHub.com, chacun avec les vérifications d'identité GitHub de l'émetteur par défaut et une liste bornée d'Apps qu'il peut atteindre. Vide, aucune clé n'est rendue. Voir [Accepter un émetteur d'entreprise GitHub.com](#enterprise-issuer). |
| `oidc.requiredAudience` | `""` | Revendication `aud` exigée pour tout le serveur, vérifiée avant le chargement de politique et avant la réservation du JTI. Vide signifie que seul le champ `audience:` de chaque politique s'applique. Renseignez-y l'URL publique de ce déploiement, pour qu'un fichier de politique trop permissif ne puisse pas accepter un jeton émis pour une autre partie de confiance. |
| `oidc.trustedJwksHosts` | `{}` | Liste d'autorisation des hôtes JWKS, par émetteur. Par défaut l'en-tête `Host` de la requête JWKS est épinglé à l'hôte de l'émetteur, pour qu'une réponse DNS forgée ne puisse pas détourner la récupération des clés de signature. Cette map est l'exception pour les émetteurs qui publient leurs clés ailleurs, comme `accounts.google.com` qui les sert depuis `www.googleapis.com`. Les clés sont des URL d'émetteur complètes, les valeurs des listes d'hôtes. |

### Accepter un émetteur d'entreprise GitHub.com {#enterprise-issuer}

Laissez les workflows d'une entreprise GitHub Enterprise Cloud atteindre des Apps choisies, avec les mêmes vérifications d'identité que GitHub.com. Une entreprise qui a activé `include_enterprise_slug` signe ses jetons avec son propre émetteur, `https://token.actions.githubusercontent.com/<slug>`. Déclaré dans `oidc.githubIssuers`, cet émetteur reçoit les vérifications de revendications signées de l'émetteur par défaut, avec le sujet immuable toujours exigé, et github-sts refuse ses jetons avec `issuer_not_enabled`, avant tout appel à GitHub, pour chaque App absente de `apps`.

```yaml
oidc:
  allowedIssuers:
    - https://token.actions.githubusercontent.com
    - https://token.actions.githubusercontent.com/myorg-enterprise
  githubIssuers:
    - issuer: https://token.actions.githubusercontent.com/myorg-enterprise
      apps:
        - deploy
```

<!-- values:pause -->

| Champ | Obligatoire | Effet |
|---|---|---|
| `issuer` | Oui | L'émetteur de l'entreprise exactement tel qu'il figure dans `iss`, `https://token.actions.githubusercontent.com/<enterprise-slug>`. Il doit aussi figurer dans `oidc.allowedIssuers`. Le chart refuse l'émetteur par défaut, qui n'a besoin d'aucune déclaration, et tout émetteur d'une autre forme, comme celui d'un GitHub Enterprise Server. |
| `apps` | Oui | Clés de `github.apps` que les jetons de cet émetteur peuvent atteindre, au moins une. Un jeton de cet émetteur qui demande une autre App est refusé, quoi que dise sa politique de confiance. |

<!-- values:resume -->

Le chart refuse de rendre un émetteur absent de `oidc.allowedIssuers`, un émetteur déclaré deux fois et une App que `github.apps` ne définit pas, comme le serveur refuse de démarrer sur chacun d'eux. L'émetteur partage les clés de l'émetteur par défaut sur le même hôte : il n'a besoin d'aucune entrée dans `oidc.trustedJwksHosts`, et la politique Cilium n'autorise cet hôte qu'une fois. Listé dans `oidc.allowedIssuers` seulement, le même émetteur reste un émetteur générique : ses jetons ne reçoivent aucune vérification d'identité GitHub, et ses politiques de confiance ne peuvent pas utiliser le bloc `github`.

`oidc.githubIssuers` exige une image github-sts qui connaît `oidc.github_issuers`, 0.1.3 ou ultérieure. Le chart refuse de rendre un émetteur sur son image par défaut tant que son `appVersion` est plus ancienne, et ne rend aucune clé tant que la liste est vide : une release qui n'en déclare aucun reste chargeable sur une image plus ancienne. Un `image.tag` ou un `image.digest` explicite relève de votre choix d'image et n'est pas vérifié : une image plus ancienne rejette la clé au démarrage, et le pod redémarre en boucle avec `field github_issuers not found in type config.OIDCConfig`. [GitHub Actions]({{< relref "/oidc-issuers/github-actions#enterprise-issuer" >}}) couvre la politique de confiance et l'activation de l'émetteur dans GitHub.

## Bundles de politiques

Un bundle ajoute une couche Rego par-dessus la politique de confiance YAML. Le serveur évalue chaque bundle applicable après que la politique de confiance a autorisé la requête et avant d'émettre un jeton d'installation GitHub : un refus émis par l'un d'eux rejette l'échange.

`bundleEnforcement` n'est pas facultatif au même titre que la liste de bundles : le serveur exige cette clé et refuse de démarrer sans valeur valide, le chart l'écrit donc systématiquement.

| Valeur | Défaut | Effet |
|---|---|---|
| `bundleEnforcement` | `"optional"` | Mode d'application, `optional` ou `required`. `optional` exécute ce que `bundles` liste et retombe sur une autorisation YAML seule quand la liste est vide. `required` fait de la couche Rego une condition de démarrage : au moins un bundle configuré, un `expected_policy_revision` par entrée, un `ref` `oci://` épinglé à `@sha256:` suivi de 64 caractères hexadécimaux, `allow_mutable_ref` et `cosign.skip_verification` laissés à false, et `fail_mode: closed` sur tout bundle s'appliquant à toutes les apps. |
| `bundles` | `[]` | Bundles Rego, transmis tels quels à la clé `bundles:` de premier niveau de la configuration du serveur, sans validation ni renommage. Les entrées utilisent donc les noms de champs snake_case du serveur, et non le camelCase du chart. Une liste vide signifie qu'aucun bundle ne s'exécute et que la politique de confiance est le seul garde-fou. |

```yaml
bundles:
  - name: enterprise-baseline
    apps: []
    ref: oci://ghcr.io/example/github-sts-policy@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    expected_policy_revision: "42"
    poll_interval: 5m
    max_staleness: 10m
    fail_mode: closed
    cosign:
      certificate_identity_regexp: '^https://github\.com/example/github-sts-policy/\.github/workflows/release\.yml@refs/heads/main$'
      certificate_oidc_issuer: https://token.actions.githubusercontent.com
```

La version du serveur épinglée par l'`appVersion` de ce chart gère les bundles.

L'authentification au registre et la vérification cosign sont deux réglages distincts. `registry.auth` détermine si le pod peut récupérer un bundle. `cosign` détermine si un bundle récupéré est digne de confiance. Renseigner le premier ne renseigne pas le second, et un bundle tiré via une connexion authentifiée reste du code de politique non vérifié tant que les champs cosign ne sont pas en place.

Trois champs désignent un chemin à l'intérieur du conteneur plutôt qu'un emplacement distant : un `ref` de fichier local, `registry.auth.password_file` et `cosign.public_key_ref`. Le chart ne monte rien pour eux. Montez le fichier avec `extraVolumes` et `extraVolumeMounts`, puis pointez le champ vers le chemin de montage. La page [Installation]({{< relref "installation" >}}) en donne un exemple complet.

`fail_mode` détermine ce qui se passe lorsqu'un bundle dépasse `max_staleness` sans rafraîchissement réussi. `closed` refuse l'échange. `open` évalue le bundle périmé et émet un avertissement et une métrique à chaque requête. Les autres champs appartiennent au serveur et non au chart : leur référence et leur sémantique d'évaluation sont décrites dans [Configuration]({{< relref "/reference/configuration" >}}).

Modifier `bundles` modifie le ConfigMap, et le template de pod en porte la somme de contrôle : le changement redémarre donc les pods.

## Prévention du rejeu

| Valeur | Défaut | Effet |
|---|---|---|
| `jti.backend` | `"memory"` | Où sont consignés les identifiants de jetons consommés : `memory` ou `redis`. `memory` est propre à chaque pod, aussi le chart refuse de se rendre avec plus d'un pod (`replicaCount` ou `autoscaling.maxReplicas` supérieur à 1) tant que ce n'est pas `redis`. |
| `jti.redisUrl` | `""` | URL de connexion Redis, écrite telle quelle dans le ConfigMap. Ne l'utilisez que pour une URL sans mot de passe. [Garder le mot de passe Redis dans un Secret](#redis-password) traite les autres. Lorsque `backend` vaut `redis`, le serveur ne démarre pas sans l'une des deux. |
| `jti.ttl` | `"1h"` | Durée de mémorisation d'un identifiant de jeton consommé. Gardez-la au moins égale à la durée de vie maximale acceptée, sinon un jeton redevient rejouable avant d'expirer. |

### Garder le mot de passe Redis dans un Secret {#redis-password}

Stockez une URL Redis qui contient un mot de passe dans un Secret que vous créez. Le chart copie `jti.redisUrl` telle quelle dans le ConfigMap : toute personne autorisée à lire les ConfigMaps du namespace, ou les valeurs de la release, peut donc y lire le mot de passe.

```bash
kubectl create secret generic github-sts-redis \
  --namespace github-sts \
  --from-literal=redis-url='redis://:example%2Fpassword@redis.example.com:6379/0'
```

Laissez `jti.redisUrl` vide et transmettez le Secret au serveur dans `GITHUBSTS_JTI_REDIS_URL` :

```yaml
jti:
  backend: redis
extraEnv:
  - name: GITHUBSTS_JTI_REDIS_URL
    valueFrom:
      secretKeyRef:
        name: github-sts-redis
        key: redis-url
```

Encodez en pourcentage les caractères réservés du mot de passe : `/` devient `%2F`, `%` devient `%25` et `#` devient `%23`. Un serveur qui ne peut pas analyser l'URL s'arrête et écrit l'URL entière dans son journal, mot de passe compris.

Le Secret est en dehors du chart rendu : le modifier ne déclenche donc pas de redéploiement. Redémarrez le Deployment pour charger la nouvelle URL.

## Limitation de débit

| Valeur | Défaut | Effet |
|---|---|---|
| `rateLimit.enabled` | `false` | Active la limitation de débit par IP sur `/sts/exchange` et `/sts/v1/trust-policy/validate`, avec un budget commun. |
| `rateLimit.rate` | `10` | Requêtes par seconde et par IP en régime établi. |
| `rateLimit.burst` | `20` | Tolérance de rafale par IP. |
| `rateLimit.exemptCidrs` | `[]` | Plages CIDR exemptées de la limite. N'exemptez que des plages que vous maîtrisez : la limite s'appuie sur l'IP du client, laquelle n'est fiable que dans la mesure où `server.trustForwardedHeaders` le permet. |

## Audit

| Valeur | Défaut | Effet |
|---|---|---|
| `audit.fileEnabled` | `false` | Écrit aussi le flux d'audit dans un fichier. Le chart monte un `emptyDir` de 100 Mio à cet effet, le système de fichiers racine étant en lecture seule. N'importe quel appelant peut remplir ce volume, et le kubelet évince alors le pod. |
| `audit.filePath` | `"/var/log/github-sts/audit.json"` | Chemin dans le conteneur. C'est son répertoire parent que le chart monte : modifier ce chemin déplace le montage avec lui. |
| `audit.bufferSize` | `1024` | Taille du tampon pour les écritures d'audit asynchrones. |

Le serveur écrit une ligne d'audit par échange sur stdout, avec `"log_channel":"audit"`, que le fichier soit actif ou non. Exportez le journal du conteneur hors du nœud avec un collecteur de journaux pour conserver la piste d'audit.

Gardez `logging.level` à `info` ou `debug`. Ce niveau filtre aussi les lignes d'audit sur stdout : `warn` supprime tous les échanges réussis, et `error` supprime en plus la plupart des refus. Sans le fichier, rien d'autre ne les enregistre.

Activez le fichier si vous avez besoin des trois champs que les lignes d'audit sur stdout ne contiennent pas : `remote_ip`, `user_agent` et `jti`, l'identifiant du jeton.

```yaml
audit:
  fileEnabled: true
```

Le fichier rend le pod plus facile à faire tomber. Rien n'en assure la rotation, le serveur audite une requête sans jeton, et une seule de ces requêtes peut écrire une ligne d'environ 1 Mo. Une centaine d'entre elles dépasse la limite de 100 Mio, et le kubelet évince le pod. À son débit par défaut, `rateLimit.enabled` retarde cela de quelques secondes sans l'empêcher : n'activez donc le fichier que si vous faites confiance à tous les appelants qui atteignent le pod. L'`emptyDir` est supprimé avec le pod : exportez aussi le fichier hors du nœud.

## Authentification des points d'entrée

| Valeur | Défaut | Effet |
|---|---|---|
| `endpointAuth.existingSecret` | `""` | Secret existant dans le namespace de la release qui contient les jetons des points d'entrée. Lorsqu'il est renseigné, le chart ne crée pas de Secret d'authentification et ignore `endpointAuth.healthToken` et `endpointAuth.metricsToken`. Le combiner avec `metrics.authToken`, obsolète, fait échouer le rendu plutôt que d'abandonner ce jeton en silence. Réglez `probes.mode` sur `tcpSocket` lorsque la sonde de vivacité est active et qu'`endpointAuth.healthKey` est renseignée, car le chart ne peut pas lire un Secret externe pour construire l'en-tête d'une sonde HTTP. |
| `endpointAuth.healthKey` | `"health-auth-token"` | Clé du Secret d'authentification qui contient le jeton porteur de `/health`. La vider déclare qu'`existingSecret` ne contient aucun jeton de santé. |
| `endpointAuth.metricsKey` | `"metrics-auth-token"` | Clé du Secret d'authentification qui contient le jeton porteur de `/metrics`. La vider déclare qu'`existingSecret` ne contient aucun jeton de métriques. |
| `endpointAuth.healthToken` | `""` | Jeton porteur exigé par `GET /health`. Une valeur vide laisse `/health` sans authentification. Le chart stocke une valeur non vide dans son Secret d'authentification. Ignoré lorsque `existingSecret` est renseigné. `/ready` reste sans authentification, donc les sondes de démarrage et de disponibilité n'utilisent pas ce jeton. |
| `endpointAuth.metricsToken` | `""` | Jeton porteur exigé par `GET /metrics`. Une valeur vide laisse `/metrics` sans authentification. Le chart stocke une valeur non vide dans son Secret d'authentification. Ignoré lorsque `existingSecret` est renseigné. Configurez le `bearerTokenSecret` du moniteur correspondant lorsque Prometheus collecte ce point d'entrée. |

Les sondes HTTP de Kubernetes ne peuvent pas obtenir la valeur d'un en-tête HTTP depuis un Secret. Pour authentifier la sonde de vivacité, le chart copie un `endpointAuth.healthToken` en ligne dans l'en-tête `Authorization` des spécifications du Deployment et du Pod. Toute personne autorisée à lire ces objets peut lire le jeton de santé. Utilisez un jeton distinct pour les métriques : sa valeur n'est pas intégrée à la spécification du Pod. Le serveur et le hook de test Helm le reçoivent par un `secretKeyRef`, et chaque moniteur le référence avec un sélecteur de clé de Secret.

Le chart ne peut pas lire `endpointAuth.existingSecret` : les deux noms de clés tiennent donc lieu de description de son contenu. Une clé non vide affirme que le Secret contient ce jeton ; une clé vidée affirme le contraire. Cela compte surtout pour les moniteurs : l'opérateur Prometheus résout `bearerTokenSecret` de façon anticipée et écarte une cible dont la clé est absente. Un Secret externe qui ne contient qu'un jeton de santé a donc besoin d'`endpointAuth.metricsKey: ""` pour éviter que le chart ne dirige Prometheus vers une clé inexistante. De même, vider `endpointAuth.healthKey` laisse `/health` non authentifié, ce qui permet à la sonde de vivacité de rester en `httpGet`. Le rendu échoue si les deux clés sont vides, car `existingSecret` n'aurait alors plus aucun effet.

Les références aux jetons dans le Deployment utilisent `secretKeyRef.optional: true`. Si `endpointAuth.existingSecret` ou l'une de ses clés manque, le pod démarre quand même sans la variable d'environnement correspondante. Le serveur interprète alors le jeton vide comme une authentification désactivée : ce comportement est ouvert en cas d'échec. Vérifiez le nom du Secret et chaque clé que vous comptez configurer après le déploiement.

Modifier un jeton en ligne change la somme de contrôle du Secret géré par le chart et fait rouler les pods. Le contenu d'`endpointAuth.existingSecret` reste hors du rendu du chart : la rotation de ce Secret ne déclenche donc aucun déploiement progressif. Redémarrez le Deployment ou configurez un dispositif de rechargement des Secrets pour injecter le nouveau jeton dans l'environnement.

## Métriques

| Valeur | Défaut | Effet |
|---|---|---|
| `metrics.enabled` | `true` | Sert les métriques Prometheus sur `/metrics` et active le test de métriques du chart. |
| `metrics.authToken` | `""` | Alias obsolète d'`endpointAuth.metricsToken`. Il reste fonctionnel et est stocké dans le Secret d'authentification géré par le chart, pas dans le ConfigMap. La combiner avec `endpointAuth.metricsToken` ou `endpointAuth.existingSecret` fait échouer le rendu, car la valeur obsolète serait sinon ignorée sans avertissement. |
| `metrics.rateLimitPoll.enabled` | `true` | Sonde périodiquement le quota de limite de débit de l'installation de chaque membre de pool, par une requête conditionnelle `GET /emojis`, pour que le quota restant soit visible avant que les échanges commencent à échouer et que les pools `rate_limit_aware` disposent de lectures pour router. |
| `metrics.rateLimitPoll.interval` | `"60s"` | Intervalle de la sonde. Seule la première sonde par jeton consomme une requête ; les suivantes reçoivent un `304 Not Modified` gratuit. |
| `metrics.rateLimitPoll.forceCountedInterval` | `""` | Durée maximale pendant laquelle une sonde peut répondre depuis un `304` en cache avant de payer une nouvelle lecture comptée. Un `304` ne porte aucune lecture exploitable pour un jeton d'installation : ce réglage borne donc l'ancienneté du quota sur lequel route `rate_limit_aware`, au prix d'une requête consommée par instance à chaque lecture forcée. `"0s"` rend chaque sonde comptée. Vide, la clé est omise de la configuration générée et la valeur par défaut du serveur, `5m`, s'applique. Ne la définissez qu'avec github-sts 0.1.2 ou ultérieure : les images plus anciennes rejettent la clé. |
| `metrics.reachabilityProbe.enabled` | `true` | Sonde périodiquement la joignabilité de l'API GitHub, ce qui distingue une panne de sortie réseau d'un refus de politique pendant un incident. |
| `metrics.reachabilityProbe.interval` | `"30s"` | Intervalle de la sonde de joignabilité. |

### ServiceMonitor

Exige les CRD Prometheus Operator. Collecte via le Service.

| Valeur | Défaut | Effet |
|---|---|---|
| `serviceMonitor.enabled` | `false` | Génère un ServiceMonitor. |
| `serviceMonitor.namespace` | `""` | Namespace de l'objet. Vide signifie le namespace de la release. |
| `serviceMonitor.labels` | `{}` | Labels supplémentaires, typiquement celui que sélectionne votre instance Prometheus. |
| `serviceMonitor.annotations` | `{}` | Annotations supplémentaires. |
| `serviceMonitor.interval` | `"30s"` | Intervalle de collecte. |
| `serviceMonitor.scrapeTimeout` | `"10s"` | Délai maximal de collecte. Gardez-le inférieur à l'intervalle. |
| `serviceMonitor.path` | `"/metrics"` | Chemin des métriques. |
| `serviceMonitor.bearerTokenSecret` | `{}` | `name` et `key` du Secret pour le jeton porteur présenté par Prometheus. Lorsque cette valeur est vide et que l'authentification des métriques est configurée, utilise par défaut le Secret d'authentification et `endpointAuth.metricsKey`. |
| `serviceMonitor.metricRelabelings` | `[]` | Réétiquetage appliqué aux échantillons collectés. |
| `serviceMonitor.relabelings` | `[]` | Réétiquetage appliqué à la cible avant la collecte. |
| `serviceMonitor.honorLabels` | `false` | Donne la priorité aux labels collectés sur ceux de la cible en cas de collision. |
| `serviceMonitor.scheme` | `""` | Schéma de collecte. Vide signifie `https` lorsque `tls.enabled` est actif, et `http` sinon. |
| `serviceMonitor.tlsConfig` | `{}` | Réglages TLS de la collecte. Vide avec `tls.enabled` actif signifie `insecureSkipVerify: true`, car Prometheus se connecte à l'IP du pod, pour laquelle un certificat de service ne porte aucun SAN. Renseignez `ca` et `serverName` pour authentifier la cible, et `cert` avec `keySecret` lorsque `tls.clientAuth.enabled` est actif. |

### PodMonitor

L'alternative au ServiceMonitor : collecte directement auprès des pods, ce qu'il faut lorsque le Service n'est pas le chemin de collecte.

| Valeur | Défaut | Effet |
|---|---|---|
| `podMonitor.enabled` | `false` | Génère un PodMonitor. |
| `podMonitor.namespace` | `""` | Namespace de l'objet. Vide signifie le namespace de la release. |
| `podMonitor.labels` | `{}` | Labels supplémentaires, typiquement celui que sélectionne votre instance Prometheus. |
| `podMonitor.annotations` | `{}` | Annotations supplémentaires. |
| `podMonitor.interval` | `"30s"` | Intervalle de collecte. |
| `podMonitor.scrapeTimeout` | `"10s"` | Délai maximal de collecte. Gardez-le inférieur à l'intervalle. |
| `podMonitor.path` | `"/metrics"` | Chemin des métriques. |
| `podMonitor.bearerTokenSecret` | `{}` | `name` et `key` du Secret pour le jeton porteur présenté par Prometheus. Lorsque cette valeur est vide et que l'authentification des métriques est configurée, utilise par défaut le Secret d'authentification et `endpointAuth.metricsKey`. |
| `podMonitor.metricRelabelings` | `[]` | Réétiquetage appliqué aux échantillons collectés. |
| `podMonitor.relabelings` | `[]` | Réétiquetage appliqué à la cible avant la collecte. |
| `podMonitor.honorLabels` | `false` | Donne la priorité aux labels collectés sur ceux de la cible en cas de collision. |
| `podMonitor.scheme` | `""` | Schéma de collecte. Vide signifie `https` lorsque `tls.enabled` est actif, et `http` sinon. |
| `podMonitor.tlsConfig` | `{}` | Réglages TLS de la collecte. Vide avec `tls.enabled` actif signifie `insecureSkipVerify: true`, car Prometheus se connecte à l'IP du pod, pour laquelle un certificat de service ne porte aucun SAN. Renseignez `ca` et `serverName` pour authentifier la cible, et `cert` avec `keySecret` lorsque `tls.clientAuth.enabled` est actif. |

Le Prometheus Operator résout `bearerTokenSecret` dans le namespace qui contient le ServiceMonitor ou le PodMonitor. Si `serviceMonitor.namespace` ou `podMonitor.namespace` diffère du namespace de la release, dupliquez le Secret du jeton dans le namespace du moniteur. Conservez le nom et la clé générés, ou réglez `bearerTokenSecret` sur le `name` et la `key` du Secret dupliqué.

## Traçage

Export de traces OTLP. Les spans exigent github-sts 0.1.2 ou ultérieure, ce que fixe l'`appVersion` de ce chart. La 0.1.1 accepte les mêmes réglages et démarre l'exportateur, mais n'émet aucun span. Le chart omet entièrement la section `tracing:` du fichier de configuration généré lorsque le traçage est désactivé : épingler un `image.tag` plus ancien reste donc sans risque.

Le serveur émet un span racine par requête, ouvert par le handler `otelhttp` placé le plus à l'extérieur de la chaîne de middlewares. Ce span est nommé d'après la route (`POST /sts/exchange`, jamais le chemin brut, car un chemin contient des noms de dépôts et rendrait la cardinalité des noms de spans illimitée) et porte `http.route` ainsi qu'une trentaine d'attributs `sts.*` et `github.*` : application et instance, scope, identité, résultat, émetteur et sujet OIDC, dépôts source et cible avec leurs propriétaires et identifiants, la chaîne des quatre jeux de permissions (installation, politique, demandées, accordées), la provenance de la politique, la décision de bundle, l'adresse du client et son user agent. Ils sont construits depuis le même événement d'audit que la ligne d'audit, au point unique par lequel passent toutes les sorties du handler : un span et son enregistrement d'audit ne peuvent donc pas décrire le même échange différemment.

Un refus de politique laisse le statut du span à `Unset` plutôt qu'à `Error`. Un refus, c'est un broker qui fait son travail ; le marquer `Error` ferait suivre aux taux d'erreur dérivés des spans la fréquence à laquelle la politique de confiance s'applique. La décision d'autorisation se lit dans l'attribut `sts.result`, où chaque résultat reste distinguable. `Error` est réservé à une défaillance du cache, à une erreur GitHub en amont et aux conditions de bundle qui échouent en mode fermé avec un 503.

Les chemins de sonde et de collecte (`/health`, `/ready`, `/healthz`, `/readyz`, `/metrics`) sont filtrés et ne produisent aucun span : une sonde kubelet déclenchée chaque seconde ne peut donc pas noyer les échanges réels dans votre backend. Un `traceparent` entrant est respecté au lieu d'être remplacé par une nouvelle racine : un échange rejoint ainsi la trace du workflow appelant. Les métriques HTTP OTel qu'`otelhttp` émettrait sinon sont désactivées, pour que rien n'apparaisse à côté des métriques `githubsts_` du chart.

Chaque étape d'un échange est un span enfant du span racine : un échange lent montre ainsi où le temps est passé, entre autres dans `sts.oidc.validate`, `sts.jti.reserve`, `github.target.resolve`, `sts.policy.load`, `sts.policy.evaluate`, `sts.bundle.evaluate` et `sts.token.issue`. Le travail GitHub s'imbrique en dessous (`github.app_pool.attempt`, puis `github.token.mint`), et les requêtes sortantes vers GitHub, la découverte OIDC et les JWKS portent des spans client HTTP OpenTelemetry. Une étape qui n'a pas été exécutée, parce qu'une étape précédente a rejeté la requête, n'a pas de span. Le [guide de traçage]({{< relref "/operations/tracing" >}}) du serveur liste chaque span et explique comment lire un échange en échec.

Ce sont des diagnostics échantillonnés ; le journal d'audit reste la source de vérité des décisions d'autorisation. L'élargissement de `trace_id` à 32 caractères hexadécimaux est indépendant de ce réglage : il est arrivé avec la v0.1.1 et s'applique que le traçage soit actif ou non.

L'activation de l'export tient en deux valeurs :

```yaml
tracing:
  enabled: true
  endpoint: otel-collector.observability:4317
```

| Valeur | Défaut | Effet |
|---|---|---|
| `tracing.enabled` | `false` | Exporte les traces OTLP. À false, le serveur installe un traceur no-op : l'instrumentation ne coûte pratiquement rien. |
| `tracing.endpoint` | `""` | Adresse du collecteur sous la forme `host:port`, sans schéma. Obligatoire lorsque le traçage est activé. Le chart ajoute le port par défaut du protocole (4317 grpc, 4318 http) si vous l'omettez, et rejette une URL au rendu : le serveur transmet cette valeur à `WithEndpoint` de l'exportateur OTLP, qui attend une adresse, si bien qu'un schéma échouerait au moment de l'export, avec pour seul symptôme un backend de traces vide. Utilisez `localhost:4317` pour un collecteur en sidecar, et des crochets pour une adresse IPv6 (`[::1]:4317`). |
| `tracing.protocol` | `"grpc"` | Transport OTLP, `grpc` ou `http`. |
| `tracing.insecure` | `true` | Exporte en clair. À true par défaut car le saut visé est celui vers un collecteur interne au cluster, sur le réseau des pods, où il n'y a aucun certificat à vérifier. Passez à false pour exporter directement vers un endpoint fournisseur sur Internet. |
| `tracing.sampleRatio` | `1.0` | Taux d'échantillonnage en tête, appliqué en `ParentBased` afin de respecter une décision d'échantillonnage entrante. Gardez `1.0` et échantillonnez en queue dans le Collector : le résultat de l'échange est inconnu au moment où l'échantillonneur de tête s'exécute, donc échantillonner ici écarte au hasard les refus et les basculements — les traces qui méritent le plus d'être conservées. |
| `tracing.timeout` | `"10s"` | Délai par export. Il l'emporte toujours sur `OTEL_EXPORTER_OTLP_TIMEOUT`, que le serveur ne consulte jamais. |
| `tracing.serviceName` | `""` | Attribut de ressource `service.name`. Vide utilise la valeur par défaut du serveur, `github-sts`. À définir lorsque deux releases exportent vers le même backend et doivent être distinguées. |
| `tracing.environment` | `""` | Attribut de ressource `deployment.environment`. Omis de la configuration lorsqu'il est vide. |
| `tracing.headersSecret.name` | `""` | Secret existant contenant les en-têtes d'authentification d'un collecteur qui les exige. Transmis via la variable d'environnement `OTEL_EXPORTER_OTLP_HEADERS` plutôt qu'écrit dans la ConfigMap, que peut lire tout détenteur de `get configmaps`. Vide désactive la variable. |
| `tracing.headersSecret.key` | `"otlp-headers"` | Clé dans ce Secret. La valeur suit la syntaxe des en-têtes OTLP : des paires `clé=valeur` séparées par des virgules, par exemple `api-key=abc,x-tenant=acme`. |

Faire tourner le Secret d'en-têtes ne redémarre pas les pods : l'annotation `checksum/config` ne le couvre pas. Relancez le Deployment vous-même après une rotation.

### Sortie réseau lorsqu'une NetworkPolicy est générée

Avec `networkPolicy.native.enabled` ou `networkPolicy.cilium.enabled`, la sortie est refusée par défaut et les spans sont perdus sans erreur nulle part. Le chart ne peut pas déduire la règle : un nom DNS ne révèle pas les labels des pods du collecteur. Ajoutez-la pour le vôtre :

```yaml
networkPolicy:
  native:
    extraEgress:
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: observability
        ports:
          - port: 4317
            protocol: TCP
  cilium:
    extraEgress:
      - toEndpoints:
          - matchLabels:
              io.kubernetes.pod.namespace: observability
        toPorts:
          - ports:
              - port: "4317"
                protocol: TCP
```

### Collecteur en sidecar

Avec l'OpenTelemetry Operator installé, injectez un sidecar et pointez le chart vers la boucle locale. Aucune configuration de collecteur côté chart n'intervient :

```yaml
podAnnotations:
  sidecar.opentelemetry.io/inject: "true"
tracing:
  enabled: true
  endpoint: localhost:4317
```

## Tests Helm

Les pods de hook `helm test`. Voir [Ressources générées]({{< relref "resources" >}}) pour ce que chacun vérifie.

| Valeur | Défaut | Effet |
|---|---|---|
| `tests.enabled` | `true` | Génère les pods de hook de test. Ils sont créés par `helm test`, jamais par `helm install`. Ignorés automatiquement lorsque `tls.clientAuth.enabled` est actif, puisque les hooks ne détiennent aucun certificat client. |
| `tests.image` | `"busybox:1.37"` | Image exécutée par les hooks. Leur script utilise `curl` lorsque l'image le fournit, et se rabat sur `wget`. BusyBox ne parle que TLS 1.2 : `tls.minVersion: "1.3"` exige donc une image curl ici. |

<!-- values:end -->

Activer les deux moniteurs collecte deux fois les mêmes séries. Choisissez-en un.

## Suite

- [Ressources générées]({{< relref "resources" >}}) pour ce que ces valeurs produisent
- [Réseau]({{< relref "networking" >}}) pour les valeurs de routage et de politique en contexte
- [Configuration]({{< relref "/reference/configuration" >}}) pour ce que le serveur fait du fichier de configuration généré
