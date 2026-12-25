---
title: Versionnement
description: Comment épingler le chart, comment ses versions sont produites, et où sont publiées les combinaisons de versions prises en charge.
weight: 8
translationKey: helm-chart-versioning
translationStatus: pending-review
---

## Choisir une référence

| Référence | Exemple | À utiliser quand |
|---|---|---|
| Version du chart | `--version {{< version >}}` | Choix par défaut. Vous relisez chaque mise à niveau explicitement. |
| Digest du chart | `oci://ghcr.io/depthmark/charts/github-sts@sha256:...` | Vous exigez une référence impossible à déplacer, ou votre moteur de politiques vérifie l'artefact du chart. |
| Aucun drapeau de version | *(omis)* | Jamais. Helm résout le chart publié le plus récent, ce qui fait dépendre la version déployée du moment où la commande a été lancée. |

Ce chart déploie un service qui émet des identifiants. Traitez-le comme toute autre dépendance privilégiée et épinglez-le, dans le fichier de valeurs comme dans l'outil de déploiement continu qui l'applique.

Lisez le [changelog](https://github.com/Depthmark/github-sts/blob/main/CHANGELOG.md) à chaque mise à niveau, même corrective, pour toutes les versions traversées et pas seulement celle d'arrivée. Le chart prend son numéro de version du serveur : une version corrective peut donc contenir un changement incompatible du chart. Les changements du chart jusqu'à la version 0.2.2 sont dans l'[ancien changelog du chart](https://github.com/Depthmark/github-sts-helm/blob/main/charts/github-sts/CHANGELOG.md).

## Version du chart et version applicative

`Chart.yaml` porte deux versions, qui n'ont pas le même sens.

| Champ | Signification |
|---|---|
| `version` | La version du chart, que vous épinglez avec `--version`. Elle est toujours égale à `appVersion`. |
| `appVersion` | La version du serveur github-sts contre laquelle le chart a été construit et testé. C'est la valeur par défaut de `image.tag`. |

Le chart {{< version >}} déploie github-sts {{< version >}} par défaut. Un changement des templates ou des valeurs attend la prochaine version du serveur et sort avec elle. Les charts jusqu'à la version 0.1.3 ne suivent pas tous cette règle : le chart 0.1.3 déploie github-sts 0.1.2.

Épinglez le chart avec `--version`, et épinglez l'image du serveur séparément avec `image.tag` ou `image.digest` lorsque les deux doivent évoluer indépendamment.

## Comment les releases sont produites

Le chart vit dans le dépôt du serveur et sort avec lui, par [Release Please](https://github.com/googleapis/release-please) avec des [commits conventionnels](https://www.conventionalcommits.org/).

1. Les commits arrivent sur `main` avec un préfixe conventionnel, par exemple `feat:` ou `fix:`.
2. Release Please maintient une pull request de release portant la nouvelle version du serveur et du chart, et l'entrée de changelog.
3. Fusionner cette pull request crée le tag, `v{{< version >}}`, et une release GitHub en brouillon.
4. Le workflow de release publie l'image du serveur, puis le chart sur `ghcr.io/depthmark/charts/github-sts`, chacun signé avec cosign et accompagné d'une attestation de provenance de build. La release GitHub devient publique en dernier, une fois son image et son chart disponibles.
5. Le workflow refuse de publier si la version du tag et celle de `Chart.yaml` divergent.

Le workflow de release s'authentifie auprès de GitHub avec [github-sts-action]({{< relref "/integrations/github-action" >}}) plutôt qu'avec un identifiant stocké : le dépôt ne conserve donc aucun jeton d'accès personnel pour ses propres releases.

## Quelle version de serveur utiliser

Les combinaisons vérifiées de versions du serveur, du chart et de l'action sont publiées dans [Compatibilité]({{< relref "/integrations/compatibility" >}}). Consultez cette page avant de mettre à niveau un composant isolément, en particulier avant d'éloigner `image.tag` de l'`appVersion` du chart.
