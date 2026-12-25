---
title: Versionnement
description: Comment épingler l'action, comment les releases sont produites, et quelle version du serveur utiliser.
weight: 6
translationKey: github-action-versioning
translationStatus: pending-review
---

## Choisir une référence

| Référence | Exemple | À utiliser quand |
|---|---|---|
| Tag de version complet | `@v{{< action "version" >}}` | Choix par défaut. Vous validez chaque mise à jour explicitement. |
| Tag de version majeure | `@v0` | Vous voulez les correctifs et les versions mineures sans une pull request par release. |
| SHA de commit | `@{{< action "commit" >}}` | Vous exigez une référence qui ne peut pas être déplacée. |
| Branche | `@main` | Jamais dans un workflow de production. |

`@main` est une cible mouvante que toute personne disposant d'un accès en écriture peut modifier. L'action émet des identifiants : traitez-la comme n'importe quelle autre dépendance privilégiée et épinglez-la.

Tant que la version majeure vaut `0`, une rupture de compatibilité incrémente la version mineure et non la majeure. `@v0` peut donc franchir une rupture de compatibilité. Épinglez un tag de version complet ou un SHA de commit si vous devez l'exclure.

Lorsque vous épinglez un SHA, notez la version correspondante dans un commentaire de fin de ligne, afin que la personne suivante sache où elle se trouve.

```yaml
      - uses: Depthmark/github-sts-action@{{< action "commit" >}} # v{{< action "version" >}}
```

## Comment les releases sont produites

Le dépôt utilise [Release Please](https://github.com/googleapis/release-please) avec les [commits conventionnels](https://www.conventionalcommits.org/).

1. Les commits arrivent sur `main` avec un préfixe conventionnel, par exemple `feat:` ou `fix:`.
2. Release Please maintient une pull request de release portant le changement de version et l'entrée de changelog.
3. Fusionner cette pull request crée la release GitHub et le tag de version, par exemple `v{{< action "version" >}}`.
4. Un job suivant déplace de force le tag de version majeure, `v0`, sur la nouvelle release.

## Quelle version du serveur utiliser

L'échange passe par `GET /sts/exchange`, dont les paramètres et la forme de réponse sont stables. Un serveur plus récent peut ajouter des paramètres facultatifs et de nouveaux codes d'erreur sans release de l'action, puisque l'action transmet les codes inconnus sans modification.

Utilisez la version actuelle du serveur, {{< version >}}. Lisez [Compatibilité]({{< relref "/integrations/compatibility" >}}) pour les incompatibilités connues.

## Comment cette documentation est publiée

Les pages de cette section résident dans le dépôt [github-sts](https://github.com/Depthmark/github-sts), avec le reste de ce site. La version et le commit qu'elles affichent sont ceux que le workflow de release de github-sts exécute lui-même. Dependabot y ouvre une pull request lorsqu'une nouvelle version de l'action sort, et cette pull request met aussi ces pages à jour.
