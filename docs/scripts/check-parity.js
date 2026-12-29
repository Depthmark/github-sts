// Copyright 2026 Alexandre Delisle
// SPDX-License-Identifier: MIT

'use strict';

/**
 * Fail when the Helm chart's pages and the chart disagree, or the Action's pages
 * and the Action.
 *
 * Run with `make docs-parity`; `make docs-check` runs it too.
 *
 * 1. Values parity: the value keys helm-docs writes into
 *    deploy/helm/github-sts/README.md match the tables in the chart's
 *    values.md, in each language.
 * 2. Resource parity: the template files under
 *    deploy/helm/github-sts/templates match the tables in the chart's
 *    resources.md, in each language.
 * 3. Translation parity: every English page of the chart has a French page with
 *    the same translationKey and weight, and vice versa.
 * 4. Action parity: the inputs and outputs of the Action's action.yml and the
 *    error codes of its index.js match the tables in its reference.md and
 *    errors.md, in each language. Both files are read from GitHub at the commit
 *    our release workflow pins, so the Dependabot pull request that moves the pin
 *    fails until the pages describe the new release.
 *
 * The chart README is the input for check 1 rather than values.yaml, because
 * helm-docs already resolves which keys are part of the documented surface:
 * a key carrying a `# --` annotation is public, an unannotated one is not.
 * CI fails when README.md is not what helm-docs writes from values.yaml, so
 * checking against it is checking against the chart.
 *
 * Names are checked, not prose, so the check stays robust while the wording
 * stays human-written.
 */

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const CHART = 'deploy/helm/github-sts';
const LANGS = ['en', 'fr'];
const pagesDir = (lang) => `docs/content/${lang}/integrations/helm-chart`;

const failures = [];

function fail(message) {
  failures.push(message);
}

/**
 * Read a file the checks depend on. A missing file is a failure to report, not
 * a crash: a page deleted in one language should produce the same readable
 * output as a page whose table drifted.
 */
function read(relPath) {
  try {
    return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
    fail(`${relPath}: file not found`);
    return '';
  }
}

/**
 * Extract the first column of every markdown table between
 * `<!-- name:begin -->` and `<!-- name:end -->`, skipping header and separator
 * rows. The region may hold several tables, so a reference page can group its
 * rows by concern and still be checked as one set. A table that documents
 * something other than the checked identifiers, such as the fields of a map
 * value, is skipped by wrapping it in `<!-- name:pause -->` and
 * `<!-- name:resume -->`.
 *
 * `backticked` is false for the helm-docs table, whose keys are bare, and true
 * for the hand-written tables, whose keys are code-formatted.
 */
function tableIdentifiers(source, marker, relPath, backticked = true) {
  const begin = source.indexOf(`<!-- ${marker}:begin -->`);
  const end = source.indexOf(`<!-- ${marker}:end -->`);
  if (begin === -1 || end === -1) {
    fail(`${relPath}: missing '${marker}' markers`);
    return [];
  }

  const names = [];
  let paused = false;
  let inBody = false;

  for (const line of source.slice(begin, end).split('\n')) {
    if (line.includes(`<!-- ${marker}:pause -->`)) {
      paused = true;
      continue;
    }
    if (line.includes(`<!-- ${marker}:resume -->`)) {
      paused = false;
      continue;
    }
    if (!line.startsWith('|')) {
      inBody = false; // anything but a table row ends the table
      continue;
    }
    if (paused) continue;
    // A |---|---| row opens the body of a table; rows above it are the header.
    if (/^\|[\s:|-]+\|$/.test(line)) {
      inBody = true;
      continue;
    }
    if (!inBody) continue;
    const cell = line.split('|')[1].trim();
    if (backticked) {
      const match = /^`([^`]+)`$/.exec(cell);
      if (match) names.push(match[1]);
    } else if (cell) {
      names.push(cell);
    }
  }

  if (names.length === 0) fail(`${relPath}: region '${marker}' has no identifiers`);
  return names;
}

function compare(label, expected, actual, relPath) {
  const missing = expected.filter((n) => !actual.includes(n));
  const extra = actual.filter((n) => !expected.includes(n));
  const duplicate = actual.filter((n, i) => actual.indexOf(n) !== i);
  if (missing.length) fail(`${relPath}: ${label} missing from the docs: ${missing.join(', ')}`);
  if (extra.length) fail(`${relPath}: ${label} documented but not implemented: ${extra.join(', ')}`);
  if (duplicate.length) fail(`${relPath}: ${label} documented twice: ${[...new Set(duplicate)].join(', ')}`);
}

// --- 1. Values parity -------------------------------------------------------

const chartReadme = `${CHART}/README.md`;
const values = tableIdentifiers(read(chartReadme), 'values', chartReadme, false).sort();

for (const lang of LANGS) {
  const rel = `${pagesDir(lang)}/values.md`;
  compare('values', values, tableIdentifiers(read(rel), 'values', rel), rel);
}

// --- 2. Resource parity -----------------------------------------------------

/**
 * Every rendering template, as a path relative to the templates directory.
 * `.tpl` files hold named helpers and render nothing on their own, so only
 * `.yaml` files count as resources.
 */
function templates(dir = '', prefix = '') {
  const abs = path.join(ROOT, CHART, 'templates', dir);
  const found = [];
  for (const entry of fs.readdirSync(abs, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      found.push(...templates(path.join(dir, entry.name), `${prefix}${entry.name}/`));
    } else if (entry.name.endsWith('.yaml')) {
      found.push(`${prefix}${entry.name}`);
    }
  }
  return found;
}

const resources = templates().sort();

if (resources.length === 0) fail(`${CHART}/templates: no templates found`);

for (const lang of LANGS) {
  const rel = `${pagesDir(lang)}/resources.md`;
  compare('templates', resources, tableIdentifiers(read(rel), 'resources', rel), rel);
}

// --- 3. Translation parity --------------------------------------------------

function pages(lang) {
  const dir = path.join(ROOT, pagesDir(lang));
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith('.md'))
    .sort();
}

function frontMatterField(source, field) {
  const match = new RegExp(`^${field}:\\s*(.+)$`, 'm').exec(source);
  return match ? match[1].trim() : null;
}

const en = pages('en');
const fr = pages('fr');

for (const file of en) {
  if (!fr.includes(file)) fail(`${pagesDir('fr')}/${file}: missing French page`);
}
for (const file of fr) {
  if (!en.includes(file)) fail(`${pagesDir('en')}/${file}: missing English page`);
}

for (const file of en.filter((f) => fr.includes(f))) {
  const enSource = read(`${pagesDir('en')}/${file}`);
  const frSource = read(`${pagesDir('fr')}/${file}`);

  for (const field of ['translationKey', 'weight']) {
    const a = frontMatterField(enSource, field);
    const b = frontMatterField(frSource, field);
    if (a === null) fail(`${pagesDir('en')}/${file}: missing '${field}' front matter`);
    if (b === null) fail(`${pagesDir('fr')}/${file}: missing '${field}' front matter`);
    if (a !== null && b !== null && a !== b) {
      fail(`${pagesDir('en')}/${file}: '${field}' differs between languages (en: ${a}, fr: ${b})`);
    }
  }

  for (const [lang, source] of [['en', enSource], ['fr', frSource]]) {
    for (const field of ['title', 'description']) {
      if (!frontMatterField(source, field)) {
        fail(`${pagesDir(lang)}/${file}: missing '${field}' front matter`);
      }
    }
  }
}

// --- 4. Action parity -------------------------------------------------------

const PIN_FILE = '.github/workflows/release-please.yml';
const actionPages = (lang) => `docs/content/${lang}/integrations/github-action`;

// shortcut: three attempts with a fixed pause, only for 5xx and network errors, to ride out raw.githubusercontent.com blips; upgrade to a proper backoff if this keeps flaking.
async function actionFile(commit, name) {
  const url = `https://raw.githubusercontent.com/Depthmark/github-sts-action/${commit}/${name}`;
  for (let attempt = 1; ; attempt++) {
    try {
      const response = await fetch(url);
      if (response.ok) return response.text();
      if (response.status < 500 || attempt === 3) throw new Error(`${url}: HTTP ${response.status}`);
    } catch (error) {
      if (attempt === 3 || error.message.startsWith(`${url}: HTTP`)) throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 2000 * attempt));
  }
}

/**
 * The keys of a top-level block of action.yml: its direct children, indented by
 * exactly two spaces.
 */
function actionKeys(source, block) {
  const body = new RegExp(`^${block}:\\n((?:(?: .*)?\\n)+)`, 'm').exec(source);
  const keys = body ? [...body[1].matchAll(/^ {2}([a-z0-9-]+):\s*$/gm)].map((m) => m[1]) : [];
  if (keys.length === 0) fail(`action.yml: '${block}:' block has no entries`);
  return keys;
}

async function checkAction() {
  const pin = /github-sts-action@([0-9a-f]{40}) # v(\S+)/.exec(read(PIN_FILE));
  if (!pin) {
    fail(`${PIN_FILE}: no github-sts-action pin`);
    return '';
  }
  const [, commit, version] = pin;
  const [actionYml, indexJs] = await Promise.all(
    ['action.yml', 'index.js'].map((name) => actionFile(commit, name))
  );
  const inputs = actionKeys(actionYml, 'inputs');
  const outputs = actionKeys(actionYml, 'outputs');
  const codes = [...new Set([...indexJs.matchAll(/'(action_[a-z_]+)'/g)].map((m) => m[1]))];
  if (codes.length === 0) fail('index.js: no action_ error codes found');

  for (const lang of LANGS) {
    const reference = `${actionPages(lang)}/reference.md`;
    const errors = `${actionPages(lang)}/errors.md`;
    compare('inputs', inputs, tableIdentifiers(read(reference), 'inputs', reference), reference);
    compare('outputs', outputs, tableIdentifiers(read(reference), 'outputs', reference), reference);
    compare('error codes', codes, tableIdentifiers(read(errors), 'action-codes', errors), errors);
  }
  return `action ${version}: ${inputs.length} inputs, ${outputs.length} outputs, ${codes.length} error codes.`;
}

// --- Report -----------------------------------------------------------------

checkAction()
  .catch((err) => fail(`cannot read the Action's release: ${err.message}`))
  .then((actionSummary) => {
    if (failures.length) {
      for (const message of failures) console.error(`error: ${message}`);
      console.error(`\n${failures.length} documentation check(s) failed.`);
      process.exit(1);
    }
    console.log(
      `chart documentation: ${values.length} chart values, ` +
      `${resources.length} templates, ${en.length} pages per language.`
    );
    console.log(actionSummary);
  });
