// Where files belong: nothing but the documents, package.json and the two start files at the top, and every source and
// test file in a folder by subject.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { MODULES, ROOT } from '../kits/source.js';
import { APP_ROOT } from '../../src/server/app-data.js';

const TOP = ['.gitattributes', '.gitignore', 'LICENSE', 'NOTICES.md', 'README.md', 'package.json', 'start-linux.sh', 'start-windows.cmd'];
// Made by npm, git or a build, not part of the source.
const MADE = ['.git', 'package-lock.json'];
const files = (dir) => readdirSync(path.join(ROOT, dir), { withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name);

test('layout: no source file lies at the top of the app folder', () => {
  assert.deepEqual(files('.').filter((f) => !TOP.includes(f) && !MADE.includes(f) && !f.endsWith('.log')), []);
});

test('layout: every module and every test lies in a folder by subject', () => {
  assert.deepEqual(files('src'), []); assert.deepEqual(files('tests'), []);
  assert.ok(MODULES.length > 100);
  const tests = readdirSync(ROOT, { recursive: true }).map((f) => f.replaceAll(path.sep, '/')).filter((f) => f.endsWith('.test.js') && !/^(node_modules|dist|data)\//.test(f));
  assert.deepEqual(tests.filter((f) => !f.startsWith('tests/')), []);
});

test('layout: the app folder found by the server is the one that holds the start files', () => {
  assert.equal(APP_ROOT, ROOT);
  for (const f of ['start-linux.sh', 'start-windows.cmd']) assert.match(readFileSync(path.join(ROOT, f), 'utf8'), /src[\\/]server[\\/]server\.js/, f);
  assert.match(readFileSync(path.join(ROOT, 'native/launcher/src/main.rs'), 'utf8'), /SERVER_JS: &str = "src\/server\/server\.js"/);
});
