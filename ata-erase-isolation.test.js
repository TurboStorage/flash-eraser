// Read-side isolation: no read module reaches the write definitions through any chain of imports, and the
// read allowlists refuse every write or destructive pair. The import walk counts static imports, re-exports,
// dynamic imports and worker paths (any relative .js or .mjs string literal), so it over-reports rather than
// misses an edge.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ATA_READ_NAMES, buildAtaRead } from './ata-commands.js';
import { STATUS_READ_NAMES, buildStatusReadCdb } from './sat-ata16.js';
import { ATA_WRITE_NAMES } from './ata-erase-commands.js';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const WRITE_MODULE = 'ata-erase-commands.js';
const READ_MODULES = ['ata-commands.js', 'ata-query.js', 'win-ata.js', 'linux-ata-read.js', 'linux-ata-status.js',
  'sat-ata16.js', 'sat-cdb.js', 'ata-hidden.js', 'ata-smart.js'];

const SPEC = /['"`](\.{1,2}\/[^'"`\s]+?\.m?js)['"`]/g;

// Modules a file names, resolved to paths relative to the repository root.
function namedBy(rel, readText) {
  const out = new Set();
  for (const m of readText(rel).matchAll(SPEC)) out.add(path.posix.normalize(path.posix.join(path.posix.dirname(rel), m[1])));
  return out;
}

// Every module reachable from the starts, including the starts themselves.
function reachable(starts, readText) {
  const seen = new Set(starts);
  const queue = [...starts];
  while (queue.length) {
    const rel = queue.shift();
    for (const next of namedBy(rel, readText)) if (!seen.has(next)) { seen.add(next); queue.push(next); }
  }
  return seen;
}

const readRepo = (rel) => readFileSync(path.join(ROOT, rel), 'utf8');

test('positive control: the walk finds a three-hop edge (ata-query.js to sat-cdb.js to ata-commands.js)', () => {
  const r = reachable(['ata-query.js'], readRepo);
  assert.ok(r.has('linux-ata-read.js'), 'one hop');
  assert.ok(r.has('sat-cdb.js'), 'two hops');
  assert.ok(r.has('ata-commands.js'), 'three hops');
});

test('positive control: a fixture chain that ends at the write module is reported', () => {
  const graph = {
    'a.js': "import { x } from './b.js';",
    'b.js': "export * from './c.js';",
    'c.js': "const w = await import('./ata-erase-commands.js');",
  };
  const r = reachable(['a.js'], (rel) => graph[rel] ?? '');
  assert.ok(r.has(WRITE_MODULE), 'a dynamic import at the end of a chain is seen');
});

test('the walk also follows worker paths written as string literals', () => {
  const graph = { 'w.js': "new Worker(new URL('./ata-erase-commands.js', import.meta.url));" };
  assert.ok(reachable(['w.js'], (rel) => graph[rel] ?? '').has(WRITE_MODULE));
});

test('no read module reaches the write definitions through any chain of imports', () => {
  const r = reachable(READ_MODULES, readRepo);
  for (const m of READ_MODULES) assert.ok(readRepo(m).length > 0, `${m} exists`);
  assert.ok(r.has('ata.js') && r.has('bridges.js'), 'the walk covers the shared read dependencies');
  assert.equal(r.has(WRITE_MODULE), false, `read modules reach ${WRITE_MODULE} through: ${[...r].filter((m) => namedBy(m, readRepo).has(WRITE_MODULE)).join(', ')}`);
});

// Pairs the read side must never build (ACS-4 r14 7.32 sanitize, 7.33 to 7.38 security, 7.1x DCO and max address,
// and the Linux and Windows read name sets). Any B4h command is refused for the reads.
const FORBIDDEN_PAIRS = [
  { cmd: 0xb4, feature: null, why: 'every SANITIZE command' },
  { cmd: 0xb1, feature: 0xc0, why: 'DCO RESTORE' },
  { cmd: 0x78, feature: 0x0001, why: 'SET ACCESSIBLE MAX ADDRESS' },
  { cmd: 0x78, feature: 0x0002, why: 'FREEZE ACCESSIBLE MAX ADDRESS' },
  ...[0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6].map((cmd) => ({ cmd, feature: null, why: 'SECURITY command' })),
];
const refused = (cmd, feature) => FORBIDDEN_PAIRS.some((p) => p.cmd === cmd && (p.feature === null || p.feature === feature));

test('the ATA read allowlist builds no refused pair, for every name and option it accepts', () => {
  for (const name of ATA_READ_NAMES) {
    const variants = name === 'read-log-ext' ? [{ log: 0x00, page: 0x00 }] : [undefined];
    for (const options of variants) {
      const r = buildAtaRead(name, options);
      assert.equal(refused(r.command, r.feature), false, `${name} builds ${r.command.toString(16)}h/${r.feature.toString(16)}h`);
    }
  }
});

test('the status read allowlist builds no refused pair (CDB bytes 14 and 3:4)', () => {
  for (const name of STATUS_READ_NAMES) {
    const cdb = buildStatusReadCdb(name);
    assert.equal(refused(cdb[14], (cdb[3] << 8) | cdb[4]), false, name);
  }
});

test('the read builders refuse every write name and every refused pair by name', () => {
  for (const name of ATA_WRITE_NAMES) {
    assert.throws(() => buildAtaRead(name), RangeError, name);
    assert.throws(() => buildStatusReadCdb(name), RangeError, name);
  }
  for (const name of ['sanitize-block', 'sanitize-crypto', 'sanitize-overwrite', 'security-unlock', 'security-erase-unit-normal']) {
    assert.throws(() => buildAtaRead(name), RangeError, name);
  }
});

test('the read and write name sets do not overlap', () => {
  const reads = new Set([...ATA_READ_NAMES, ...STATUS_READ_NAMES]);
  for (const name of ATA_WRITE_NAMES) assert.equal(reads.has(name), false, name);
});

// The SANITIZE STATUS EXT builder has its own file (it can move SD4 to SD0). Only the executors and the
// status command may import it: the read modules must not reach it.
test('no read module reaches the SANITIZE STATUS EXT builder (ata-sanitize-status.js)', () => {
  const r = reachable(READ_MODULES, readRepo);
  assert.equal(r.has('ata-sanitize-status.js'), false);
});

test('no read module reaches the erase flow or the password files', () => {
  const r = reachable(READ_MODULES, readRepo);
  for (const m of ['ata-erase-flow.js', 'ata-secret.js', 'win-ata-password.js', 'linux-ata-password.js']) assert.equal(r.has(m), false, m);
});
