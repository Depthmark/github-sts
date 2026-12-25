---
title: Versioning
description: How to pin the action, how releases are produced, and which server release to run.
weight: 6
translationKey: github-action-versioning
---

## Choose a reference

| Reference | Example | Use when |
|---|---|---|
| Full version tag | `@v{{< action "version" >}}` | Default choice. You review upgrades explicitly. |
| Major version tag | `@v0` | You want patch and minor updates without a pull request per release. |
| Commit SHA | `@{{< action "commit" >}}` | You require a reference that cannot be moved. |
| Branch | `@main` | Never in a production workflow. |

`@main` is a moving target that anyone with write access can change. The action mints credentials, so treat it the way you treat any other privileged dependency and pin it.

While the major version is `0`, a breaking change increments the minor version rather than the major. `@v0` can therefore move across a breaking change. Pin to a full version tag or a commit SHA if you need to rule that out.

When pinning to a SHA, record the version it corresponds to in a trailing comment so the next reader can tell what they are on.

```yaml
      - uses: Depthmark/github-sts-action@{{< action "commit" >}} # v{{< action "version" >}}
```

## How releases are produced

The repository uses [Release Please](https://github.com/googleapis/release-please) with [conventional commits](https://www.conventionalcommits.org/).

1. Commits land on `main` with a conventional prefix, such as `feat:` or `fix:`.
2. Release Please maintains a release pull request carrying the version bump and the changelog entry.
3. Merging that pull request creates the GitHub release and the version tag, for example `v{{< action "version" >}}`.
4. A follow-up job force-moves the major version tag, `v0`, onto the new release.

## Which server release to run against

The exchange uses `GET /sts/exchange`, whose parameters and response shape are stable. A newer server can add optional parameters and new error codes without an action release, because the action forwards unknown codes unchanged.

Run the current server release, {{< version >}}. Read [Compatibility]({{< relref "/integrations/compatibility" >}}) for the known incompatibilities.

## How this documentation is published

The pages in this section live in the [github-sts](https://github.com/Depthmark/github-sts) repository, with the rest of this site. The version and the commit they show are the ones the release workflow of github-sts runs itself. Dependabot opens a pull request there when a new release of the action is out, and that pull request also updates these pages.
