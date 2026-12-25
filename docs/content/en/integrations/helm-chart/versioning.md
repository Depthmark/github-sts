---
title: Versioning
description: How to pin the chart, how chart releases are produced, and where the supported version combinations are published.
weight: 8
translationKey: helm-chart-versioning
---

## Choose a reference

| Reference | Example | Use when |
|---|---|---|
| Chart version | `--version {{< version >}}` | Default choice. You review upgrades explicitly. |
| Chart digest | `oci://ghcr.io/depthmark/charts/github-sts@sha256:...` | You require a reference that cannot be moved, or your policy engine verifies the chart artifact. |
| No version flag | *(omitted)* | Never. Helm resolves the newest published chart, so the deployed version becomes a function of when the command ran. |

The chart deploys a service that mints credentials. Treat it the way you treat any other privileged dependency and pin it, in the values file and in whatever CD tool applies it.

Read the [changelog](https://github.com/Depthmark/github-sts/blob/main/CHANGELOG.md) at every upgrade, patch releases included, across every version you cross and not only the one you land on. The chart takes its version number from the server, so a patch release can hold a breaking chart change. Chart changes up to 0.2.2 are in the [chart's former changelog](https://github.com/Depthmark/github-sts-helm/blob/main/charts/github-sts/CHANGELOG.md).

## Chart version and app version

`Chart.yaml` carries two versions, and they mean different things.

| Field | Meaning |
|---|---|
| `version` | The version of the chart, which you pin with `--version`. It always equals `appVersion`. |
| `appVersion` | The github-sts server release the chart was built and tested against. It is the default for `image.tag`. |

Chart {{< version >}} deploys github-sts {{< version >}} by default. A change to the templates or the values waits for the next server release and ships with it. Charts up to 0.1.3 do not all follow this rule: chart 0.1.3 deploys github-sts 0.1.2.

Pin the chart with `--version`, and pin the server image separately with `image.tag` or `image.digest` when you need the two to move independently.

## How releases are produced

The chart lives in the server's repository and is released with it, by [Release Please](https://github.com/googleapis/release-please) with [conventional commits](https://www.conventionalcommits.org/).

1. Commits land on `main` with a conventional prefix, such as `feat:` or `fix:`.
2. Release Please maintains a release pull request carrying the new version of the server and of the chart, and the changelog entry.
3. Merging that pull request creates the tag, `v{{< version >}}`, and a draft GitHub release.
4. The release workflow publishes the server image, then the chart to `ghcr.io/depthmark/charts/github-sts`, each signed with cosign and carrying a build provenance attestation. The GitHub release becomes public last, once its image and its chart exist.
5. The workflow refuses to publish if the tag version and the `Chart.yaml` version disagree.

The release workflow authenticates to GitHub with [github-sts-action]({{< relref "/integrations/github-action" >}}) rather than with a stored credential, so the repository holds no personal access token for its own releases.

## Which server release to run against

Verified combinations of server, chart, and action releases are published in [Compatibility]({{< relref "/integrations/compatibility" >}}). Check that page before upgrading one component on its own, particularly before overriding `image.tag` away from the chart's `appVersion`.
