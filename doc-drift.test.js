// Doc drift: the docs and module headers once called the server
// read only and said the Windows executors had no web route, after POST /api/erase existed. This
// test fails if that wording comes back, and checks that every tool the README names ships.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { releaseFiles, readmeToolsMissing } from './tools/release.mjs';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const read = (rel) => readFileSync(path.join(ROOT, rel), 'utf8');

// Stale claims, matched after line breaks and comment markers are collapsed (headers wrap mid-sentence).
const BANNED = [/\bGET[- ]only\b/i, /\bno HTTP endpoint\b/i];

// Known stale headers, each with the phrase it still holds. Empty now (win-prep.js was fixed);
// an entry added here must be removed once its header is fixed: the test below fails when the
// phrase is gone, so an exception cannot outlive the fix.
const KNOWN = new Map();

// The leading comment block of a module (after an optional shebang), as one line of text.
function headerText(source) {
  const lines = source.split(/\r?\n/);
  if (lines[0]?.startsWith('#!')) lines.shift();
  const out = [];
  for (const l of lines) { if (!/^\s*\/\//.test(l)) break; out.push(l.replace(/^\s*\/\/\s?/, '')); }
  return collapse(out.join(' '));
}
const collapse = (s) => s.replace(/\s+/g, ' ');

function sources() {
  const docs = readdirSync(path.join(ROOT, 'docs')).filter((f) => f.endsWith('.md')).map((f) => `docs/${f}`);
  const modules = readdirSync(ROOT).filter((f) => f.endsWith('.js') && !f.endsWith('.test.js'));
  const tools = readdirSync(path.join(ROOT, 'tools')).filter((f) => f.endsWith('.mjs')).map((f) => `tools/${f}`);
  return [
    ...['README.md', ...docs].map((rel) => ({ rel, text: collapse(read(rel)) })),
    ...[...modules, ...tools].map((rel) => ({ rel, text: headerText(read(rel)) })),
  ];
}

test('doc drift: no doc or module header calls the server GET only or says an executor has no web route', () => {
  const hits = [];
  for (const { rel, text } of sources()) {
    for (const re of BANNED) {
      const m = text.match(re);
      if (m && !(KNOWN.get(rel)?.test(text))) hits.push(`${rel}: "${m[0]}"`);
    }
  }
  assert.deepEqual(hits, []);
});

test('doc drift: every known exception still matches (drop it once the header is fixed)', () => {
  for (const [rel, re] of KNOWN) assert.ok(re.test(headerText(read(rel))), `${rel} no longer has the known stale phrase; remove it from KNOWN`);
});

test('doc drift: the header reader joins wrapped comment lines and stops at the first code line', () => {
  const src = '#!/usr/bin/env node\n// Used only from the tool; there is no\n// HTTP endpoint.\nimport x from "./x.js";\n// there is no HTTP endpoint later on\n';
  assert.equal(headerText(src), 'Used only from the tool; there is no HTTP endpoint.');
  assert.ok(BANNED[1].test(headerText(src)));
});

test('release: a tool the README names but package.json files leaves out is reported', () => {
  const readme = 'Run `tools/a.mjs` or `tools/b.mjs --x`; see tools/a.mjs again and `tools/c.mjs`.';
  assert.deepEqual(readmeToolsMissing(readme, ['tools/a.mjs', 'server.js']), ['tools/b.mjs', 'tools/c.mjs']);
  assert.deepEqual(readmeToolsMissing('no tools here', []), []);
});

test('release: every tool the real README names is in package.json files', () => {
  assert.deepEqual(readmeToolsMissing(read('README.md'), releaseFiles(ROOT).files), []);
});
