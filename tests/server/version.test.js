import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { VERSION } from '../../src/server/version.js';
import { buildCertificate, certificateHtml } from '../../src/erase/certificate.js';
import { createJobRunner } from '../../src/erase/erase-jobs.js';
import { releaseFiles } from '../../packaging/release.mjs';

const read = (f) => readFileSync(new URL(f, import.meta.url), 'utf8');
const pkg = JSON.parse(read('../../package.json'));

test('the version module says what package.json says, and ships', () => {
  assert.equal(VERSION, pkg.version);
  assert.ok(releaseFiles().files.includes('src/server/version.js'));
});

test('the page footer, the README downloads and the programs state the same version', () => {
  assert.match(read('../../ui/index.html'), new RegExp(`<span id="app-version">${VERSION.replaceAll('.', '\\.')}</span>`));
  for (const m of read('../../README.md').matchAll(/flash-eraser-(\d+\.\d+\.\d+)-/g)) assert.equal(m[1], VERSION);
  for (const f of ['../../native/launcher/Cargo.toml', '../../native/native-probe/Cargo.toml', '../../native/service/Cargo.toml']) assert.match(read(f), new RegExp(`^version = "${VERSION.replaceAll('.', '\\.')}"`, 'm'), f);
});

test('a certificate names the version in JSON and HTML', () => {
  const c = buildCertificate({ device: { model: 'Test Drive' }, method: { method: 'sanitize-block' }, result: {} });
  assert.equal(c.tool.version, VERSION);
  assert.ok(certificateHtml(c).includes(`Flash Eraser ${VERSION}`));
});

test('a job runner made without a version puts the app version on its certificates', async () => {
  let given;
  const device = { id: 'disk-3', path: '\\\\.\\PhysicalDrive3', model: 'Test Drive', serial: 'S1', size: 1e9, bus: 'NVMe' };
  const r = createJobRunner({ platform: 'win32', query: async () => ({ status: 'reported', identity: { result: 'match' }, identifyController: { serial: 'I1', firmware: 'F' } }),
    plan: () => ({ methods: [{ method: 'sanitize-block', label: 'Sanitize block', available: true, blockers: [] }] }), isAdmin: async () => true, tmp: 'C:\\tmp',
    runDir: (id) => `C:\\ProgramData\\FlashEraser-run-${id}`, removeRun: async () => {}, removeFile: async () => {}, makeDir: async () => {}, readText: async () => '{}', operator: 'tester', host: 'pc',
    executors: { sanitize: async () => ({ ok: true, sent: true, commandState: 'sent' }) },
    certify: (args) => { given = buildCertificate(args); return given; } });
  const started = await r.start({ device, methodId: 'sanitize-block', confirm: 'ERASE', expected: { model: 'Test Drive', serial: 'S1', identifySerial: 'I1', size: 1e9, path: device.path, uniqueId: null } });
  assert.equal(started.error, undefined);
  for (let i = 0; i < 200 && !given; i++) await new Promise((res) => setTimeout(res, 5));
  assert.equal(given.tool.version, VERSION);
});

test('every command line tool that saves a report names the version in it', () => {
  for (const name of ['erase', 'erase-sas', 'erase-win', 'overwrite-linux', 'overwrite-win', 'scan-linux', 'scan-win', 'tcg-erase', 'tcg-erase-win', 'tcg-manage']) {
    const source = read(`../../tools/${name}.mjs`);
    assert.match(source, /import \{ TOOL \} from '\.\.\/src\/server\/version\.js';/, name);
    for (const call of source.matchAll(/writeFile\(a\.report, JSON\.stringify\((.{0,20})/g)) assert.ok(call[1].startsWith('{ tool: TOOL, ...'), `${name}: ${call[0]}`);
  }
});
