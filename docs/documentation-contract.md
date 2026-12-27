# Documentation Contract

Version: 4.1.0
Last updated: 2026-12-26

This contract defines the shared documentation standards for the github-sts ecosystem:
**github-sts**, which holds the server and its Helm chart, and **github-sts-action**.

## One repository

`Depthmark/github-sts` holds the whole site: the server's pages, the pages of its
Helm chart, and the pages of `github-sts-action`. The site imports no page from
another repository, and `docs/go.mod` requires the theme alone: the
[kit](https://github.com/Depthmark/depthmark.github.io/tree/main/kit) that every
Depthmark site shares, and Hextra, which it builds on. One pull request changes a
page, and the same checks read every page.

| Component | Code | Pages |
|---|---|---|
| Server | This repository | `docs/content/{en,fr}/` |
| Helm chart | `deploy/helm/github-sts` | `docs/content/{en,fr}/integrations/helm-chart/` |
| Action | `Depthmark/github-sts-action` | `docs/content/{en,fr}/integrations/github-action/` |

- A pull request that adds, renames, or removes a chart value or template updates
  `values.md` or `resources.md` in both languages, and runs
  `make -C deploy/helm helm-docs schema`.
- The Action pages describe the release that `.github/workflows/release-please.yml`
  pins. The pull request that moves that pin updates `reference.md` and
  `errors.md` in both languages when an input, an output, or an error code changed.

## Versions

A page never contains a typed release of github-sts, its chart, or its Action. It
prints one with a shortcode:

| Shortcode | Prints | Read from |
|---|---|---|
| `{{< version >}}` | The release of the server and its chart | `.release-please-manifest.json` |
| `{{< action "version" >}}` | The release of the Action | The pin in `.github/workflows/release-please.yml` |
| `{{< action "commit" >}}` | The commit of that release | The same pin |

Release-please writes the first one. Dependabot moves the second, because it is the
release our own release workflow runs. The site is deployed when a release is
published, not when its commit lands on `main`.

A version in a sentence is allowed when it is a fact about the past, such as "needs
github-sts 0.1.1 or later".

## Cross-language anchors

A page links to the same heading in both languages, but a heading's French slug
differs from its English one. `## Error responses` becomes `#error-responses` while
`### Réponses d'erreur` becomes `#réponses-derreur`, and a link that appends
`#error-responses` to a `relref` resolves in English and silently lands at the
top of the page in French.

Any heading that is linked to by anchor from another page carries an explicit,
language-independent id, written once in English and used in both trees:

```markdown
### Réponses d'erreur {#error-responses}
```

An anchor that resolves in the English tree then resolves in the French tree.
Adding an explicit id to a heading that already has inbound links changes its
URL, so add the id and update the referring links in the same change. `check-links.py` verifies every fragment against the rendered
`id` attributes, in both languages, and is the reason this rule is enforceable
rather than aspirational.

Note that `{{< relref "/reference/api" >}}#error-responses` puts the anchor
outside the shortcode, where Hugo never validates it. Prefer
`{{< relref "/reference/api#error-responses" >}}`, which fails the build when
the page is missing, and leave anchor verification to `check-links.py`.

## Common Structure

```
docs/
  content/en/, content/fr/
  layouts/
  assets/
  static/
  scripts/            validation tooling, see Validation Rules
  documentation-contract.md
  hugo.yaml
  .hugo-version       pinned Hugo, read by both workflows and the Makefile
  go.mod, go.sum      theme pin
.github/workflows/
  docs-check.yml      gates on pull_request
  deploy-github-page.yml
```

## Language Policy

- **English** is the source language for all documentation.
- **French** is the required translated language.
- English is published at the default path (no prefix).
- French is published under the `/fr/` prefix.
- Use Hugo `translationKey` front matter so the language switcher opens the equivalent page.

## Protected Terminology

The following terms must use consistent translations. The authoritative glossary lives in `docs/scripts/translate-glossary.json`.

| English | French | Notes |
|---|---|---|
| `github-sts` | `github-sts` | Never translate the project name |
| `OIDC` | `OIDC` | Never translate |
| `GitHub App` | `GitHub App` | Never translate |
| `GitHub Actions` | `GitHub Actions` | Never translate |
| `trust policy` | `politique de confiance` | |
| `audience` | `audience` | Keep English; it's an OIDC concept |
| `issuer` | `émetteur` | |
| `least privilege` | `privilège minimal` | |
| `replay` | `rejeu` | |
| `JWKS` | `JWKS` | Never translate |
| `JWT` | `JWT` | Never translate |
| `Rego` | `Rego` | Never translate |
| `bundle` | `bundle` | Keep English in Rego context |
| `token exchange` | `échange de jeton` | |
| `installation token` | `jeton d'installation` | |
| `subject` (literal claim key, e.g. `subject:` in a trust policy) | `subject` | Never translate as a YAML/JWT key; `subject` as prose may still read naturally in French |
| `subject_pattern` (literal claim key) | `subject_pattern` | Never translate |
| `audience` (literal claim key, e.g. `audience:`) | `audience` | Never translate as a YAML/JWT key |
| `issuer` (literal claim key, e.g. `issuer:`) | `issuer` | Never translate as a YAML/JWT key; `issuer` as prose translates to `émetteur` |

## Writing Style

- **Task-first:** Lead with what the user wants to accomplish.
- **Concise:** Each sentence should carry weight.
- **Active voice:** "The server validates the token" not "The token is validated by the server."
- **Security-first:** Explain the security implication of every configuration choice.
- **Stable headings:** Heading text becomes anchors. Do not rename casually.
- **Examples before references:** Show a working example before a full reference table.

## Example Rules

All documentation examples must follow these rules:

1. **Fake credentials only:** Use fictional IDs, domains, tokens (e.g., `123456`, `myorg`, `stsexample.com`, `ghs_xxxxxxxxxxxxxxxxxxxx`).
2. **Explicit audiences:** Every OIDC token request example must use `core.getIDToken('https://sts.example.com')`, never the repo URL default.
3. **Pinned versions:** Use a specific tag or commit SHA, never `@main`. For a release of ours, use the shortcodes of [Versions](#versions).
4. **Least-privilege permissions:** Grant only the minimum permissions the example requires.
5. **Immutable identity:** Use `subject` (exact match) whenever possible, not `subject_pattern`.
6. **No organization scope** unless the current server release supports it (current: not supported).

## Validation Rules

Every documentation pull request must pass `make docs-check`, which the
`docs-check.yml` workflow runs on every pull request touching `docs/**` or
`deploy/helm/**`:

1. **Build:** Hugo Extended at the version in `docs/.hugo-version`, with
   `--panicOnWarning` and the production `baseURL`, so a green check cannot
   coexist with a failing deploy.
2. **Bilingual parity:** `docs/scripts/check-translations.py`. Page-for-page
   correspondence in both directions, `translationKey` on every page, matching
   heading counts, and a minimum French-to-English word ratio. Known drift is
   recorded in `docs/scripts/translation-baseline.json`; new drift fails.
3. **Rendered link and anchor check:** `docs/scripts/check-links.py` against
   `docs/public`. Hugo's `relref` validates the target page but not the
   fragment, so anchors are checked separately.
4. **Writing standard:** `docs/scripts/check-style.py` for the mechanical rules
   in `.agents/standards/WRITING_STANDARD.md`, and for typed versions.
5. **Parity:** `docs/scripts/check-parity.js`. Every chart value and every
   template appears in `values.md` and `resources.md`, and every input, output and
   error code of the pinned Action release in `reference.md` and `errors.md`, in
   both languages.

One rule is still enforced by review rather than by a script:

6. **Secret scanning:** No real private keys, tokens, passwords, or production endpoints.
## Release Rules

1. Update release notes (auto-generated by release-please).
2. Merge documentation updates with, or before, the release publication.
3. `release.yml` deploys the site after it publishes the release.

## Changelog

### 4.1.0 (2026-12-26)

- The theme, header, footer, fonts and colours come from the kit that every
  Depthmark site shares. `docs/go.mod` pins a commit of its default branch,
  because the kit publishes no tag.

### 4.0.0 (2026-12-25)

- The pages of `github-sts-action` live in this repository, and no satellite is
  left. The import, its pin, and the synchronized copy of this contract are gone.
- A page prints a release with a shortcode, and a typed one fails the check.
- The compatibility matrix is removed for the time being. No test runs the server,
  the chart, and the Action together, so nothing kept it true.
- The site is deployed when a release is published.

### 3.0.0 (2026-12-25)

- The Helm chart and its pages live in this repository, so `github-sts-helm` is
  no longer a satellite and has no pin to move. `github-sts-action` is the only
  satellite left.

### 2.2.0 (2026-08-25)

- Import rules describe the interim commit pin: a satellite whose documentation
  has merged but not released may be pinned by commit, so a documentation change
  does not force a release of the component. The pin is still reproducible
  because Go resolves the reference once and records the commit rather than the
  branch. It must be replaced by a tag at the satellite's next release, and the
  commit must be on the default branch.

### 2.1.0 (2026-08-20)

- Satellite modules are declared at the repository root rather than in `docs/`,
  so the pin is the release tag release-please already creates. This removes the
  hand-maintained `docs/vX.Y.Z` tag and the pseudo-version fallback that
  silently replaced it when it was missing.
- Documented that satellites link to each other's mounted sections, which makes
  renaming a mount target a coordinated release.
- Documented the cross-language anchor rule.
- Mounts use `sites.matrix.languages` instead of the deprecated
  `module.mounts.lang`, and `docs/.hugo-version` moves to 0.164.0 in the same
  commit. The two are a single atomic change: the old key warns on new Hugo and
  the new key silently drops the French mounts on old Hugo.

### 2.0.0 (2026-08-19)

- One site, one repository. `github-sts` is the site repository; `github-sts-helm`
  and `github-sts-action` are content-only satellites with no `hugo.yaml`, no
  theme, and no deploy workflow of their own.
- Satellites may link to each other's mounted sections, which makes renaming a
  mount target a coordinated release across every satellite that references it.
- Satellite content is imported as a pinned Hugo module and mounted under
  Integrations. Copying, branch imports, `@latest`, build-time remote fetching,
  iframes, and scraping are all prohibited.
- Publishing a satellite documentation change takes two merges: release the
  satellite, then move the pin here.
- Validation rules now name the four scripted gates and the workflow that runs
  them, replacing the `task docs:*` commands, which never existed in this
  repository.

### 1.0.0 (2026-08-11)

- Initial contract.
