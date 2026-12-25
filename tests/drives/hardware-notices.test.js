import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { planErase, HARDWARE_TESTED } from '../../src/erase/erase-plan.js';
import { analysedStornvme } from '../../src/windows/windows-erase-transports.js';
import { GUIDED, createJobRunner } from '../../src/erase/erase-jobs.js';
import { EXPERIMENTAL_NOTICE } from '../../src/erase/experimental.js';
import { certificateHtml } from '../../src/erase/certificate.js';
import { driveSection } from '../../src/drives/report.js';
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import { handleTcgLock } from '../../src/tcg/tcg-lock-route.js';

test('every guided route without a verified hardware run carries the hardware notice', () => {
  const validation = readFileSync(new URL('../../docs/HARDWARE-VALIDATION.md', import.meta.url), 'utf8');
  assert.match(validation, /Linux Format NVM, user data erase/); assert.match(validation, /Windows Sanitize block erase through SCSI SANITIZE/); assert.match(validation, /Windows Sanitize crypto erase through SCSI SANITIZE/); assert.match(validation, /Windows overwrite, complete/); assert.match(validation, /Windows Format NVM through SCSI SANITIZE/); assert.match(validation, /Linux Sanitize block and crypto erase/);
  assert.deepEqual(HARDWARE_TESTED, { win32: ['win-format-user-data', 'sanitize-block', 'sanitize-crypto', 'overwrite'], linux: ['format-user-data', 'format-crypto', 'sanitize-block', 'sanitize-crypto'] });
  const families = [['NVMe', 'nvme', (id) => !/^(ata|scsi)-/.test(id)], ['SATA', 'sata', (id) => id.startsWith('ata-')], ['SAS', 'sas', (id) => id.startsWith('scsi-')]];
  for (const platform of ['win32', 'linux']) for (const [bus, family, routes] of families) {
    const device = { path: platform === 'win32' ? '\\\\.\\PhysicalDrive3' : '/dev/nvme0n1', model: 'Fixture', serial: 'S', bus, size: 16 * 1024 * 1024, system: false, boot: false, volumes: [] };
    const plan = planErase({ platform, device, osBuild: 26300 });
    for (const id of GUIDED[platform].filter(routes)) {
      const method = plan.methods.find((m) => m.method === id); assert.ok(method, id);
      if (HARDWARE_TESTED[platform].includes(id)) { assert.equal(method.hardwareTested, true); if (platform === 'win32') assert.match(method.hardwareNotice, /never (?:been )?run/, `${id} says what has not run`); }
      else { assert.equal(method.hardwareTested, false); assert.equal(method.hardwareNotice, EXPERIMENTAL_NOTICE[family]); assert.equal(method.experimental, EXPERIMENTAL_NOTICE[family]); assert.ok(method.warnings.includes(method.hardwareNotice)); }
    }
  }
});

const fixtureDevice = (over = {}) => ({ path: '\\\\.\\PhysicalDrive3', model: 'Fixture', serial: 'S1', bus: 'NVMe', size: 16 * 1024 * 1024, system: false, boot: false, volumes: [], ...over });
const id = { model: 'Fixture', serial: 'S1', firmware: 'F1', namespaces: 1, cmic: 0, vendorId: 1, sanicap: { raw: 0, cryptoErase: false, blockErase: false, overwrite: false }, oacs: { formatNvm: true, securitySendReceive: false, deviceSelfTest: false }, fna: { cryptoEraseSupported: true }, unallocatedCapacityBytes: '0' };
const ns = { currentFormat: 0, formats: [{ index: 0, metadataBytes: 0 }], protectionInformation: 0 };
const winPlan = (nvmeDriver, over = {}) => planErase({ platform: 'win32', osBuild: 26300, device: fixtureDevice(), identifyController: { ...id, ...over }, identifyNamespace: ns, identity: { result: 'match' }, ...(nvmeDriver === undefined ? {} : { nvmeDriver }) });
const driver = (build, revision, stack = 'classic') => ({ stack, driver: { disk: stack === 'native' ? 'nvmedisk' : 'disk', controller: 'stornvme', major: 10, build, revision } });
const row = (plan, m) => plan.methods.find((x) => x.method === m);

test('a SATA or SAS drive carries the label of its own kind on the routes shared with NVMe', () => {
  for (const [bus, family] of [['SATA', 'sata'], ['SAS', 'sas']]) {
    const m = row(planErase({ platform: 'linux', device: fixtureDevice({ path: '/dev/sda', bus }) }), 'overwrite');
    assert.equal(m.experimental, EXPERIMENTAL_NOTICE[family]); assert.equal(m.hardwareNotice, EXPERIMENTAL_NOTICE[family]);
  }
});

test('stornvme.sys revisions 7920 and 10248 count as analysed, the ones between them do not', () => {
  const at = (revision, build = 26100, major = 10) => analysedStornvme({ major, build, revision });
  assert.deepEqual([7919, 7920, 7921, 9278, 10247, 10248, 10300].map((r) => at(r)), [false, true, false, false, false, true, true]);
  assert.equal(at(7920, 26200), false); assert.equal(at(7920, 26100, 6), false); assert.equal(analysedStornvme(null), false);
});

test('the plan labels a Windows driver build that was not analysed, on the choice, before the run', () => {
  const analysed = row(winPlan(driver(26100, 10248)), 'win-format-user-data');
  assert.equal(analysed.experimental, undefined); assert.equal(analysed.hardwareTested, true); assert.equal(analysed.available, true, analysed.blockers.join());
  const other = winPlan(driver(27000, 1));
  const m = row(other, 'win-format-user-data');
  assert.match(m.experimental, /^Experimental: not yet proven on a real drive: stornvme\.sys major 10, build 27000, revision 1 was not analysed for this route/);
  assert.equal(m.available, true, m.blockers.join()); assert.equal(m.hardwareTested, false); assert.equal(m.hardwareNotice, m.experimental);
  assert.notEqual(other.recommended, 'win-format-user-data');
});

test('the native NVMe driver is labelled on the Sanitize rows', () => {
  const plan = winPlan(driver(26100, 10248, 'native'), { sanicap: { raw: 3, cryptoErase: true, blockErase: true, overwrite: false } });
  for (const m of ['sanitize-block', 'sanitize-crypto']) assert.match(row(plan, m).experimental, /native NVMe driver \(nvmedisk\) has not run with this route/);
});

test('a driver version that was not read is a warning, never a blocker', () => {
  for (const nvmeDriver of [null, { stack: null, driver: null, error: 'x' }]) {
    const m = row(winPlan(nvmeDriver), 'win-format-user-data');
    assert.equal(m.available, true, m.blockers.join());
    assert.match(m.warnings.join(' '), /driver version was not read/);
    assert.doesNotMatch(m.warnings.join(' '), /refuses any driver other than stornvme\.sys 10/);
  }
  assert.doesNotMatch(row(winPlan(driver(26100, 10248)), 'win-format-user-data').warnings.join(' '), /version was not read/);
});

test('the label is on the job status, the job record, the certificate and the report', async () => {
  const label = EXPERIMENTAL_NOTICE.nvme, saved = [];
  const device = { id: 'd', ...fixtureDevice() };
  const runner = createJobRunner({ platform: 'win32', query: async () => ({ identifyController: { model: 'Fixture', serial: 'S1' } }), isAdmin: async () => true, tmp: 'C:\\tmp', runDir: (i) => `C:\\run-${i}`, removeRun: () => {}, readText: async () => '{}', operator: 'o', host: 'h',
    store: { save: async (r) => saved.push(structuredClone(r)), list: async () => [] },
    plan: () => ({ methods: [{ method: 'sanitize-overwrite', label: 'Sanitize: overwrite', assurance: 'purge', available: true, blockers: [], warnings: [label], hardwareNotice: label, experimental: label }] }),
    executors: { sanitize: async () => ({ sent: true, commandState: 'sent', ok: true }) } });
  const { jobId } = await runner.start({ device, methodId: 'sanitize-overwrite', confirm: 'ERASE', expected: driveIdentity(device, 'S1') });
  assert.equal(saved[0].experimental, label, 'on the record written before the command');
  await new Promise((r) => setTimeout(r, 20));
  assert.equal((await runner.status(jobId)).experimental, label);
  assert.equal(saved.at(-1).experimental, label);
  const cert = JSON.parse(runner.certificate(jobId).body);
  assert.equal(cert.experimental, label);
  assert.match(certificateHtml(cert), /<th>Label<\/th><td>Experimental: not yet proven on a real drive/);
  const html = driveSection({ device, platform: 'win32', plan: { methods: [{ method: 'overwrite', label: 'Overwrite', available: true, blockers: [], experimental: label, dryRunCommand: 'x' }] } });
  assert.match(html, /Experimental: not yet proven on a real drive/);
});

test('an overwrite standard with more passes, and the capacity check, are labelled', async () => {
  const m = row(winPlan(driver(26100, 10248)), 'overwrite');
  assert.equal(m.experimental, undefined, 'one pass with read-back has run');
  assert.equal(m.standards.capacityExperimental, EXPERIMENTAL_NOTICE.nvme);
  for (const s of m.standards.list) assert.equal(s.experimental, s.passes > 1 ? EXPERIMENTAL_NOTICE.nvme : null, s.id);
  const saved = [];
  const runner = createJobRunner({ platform: 'win32', query: async () => ({}), plan: () => ({ methods: [m] }), isAdmin: async () => true, tmp: 'C:\\tmp', runDir: (i) => `C:\\run-${i}`, removeRun: () => {}, readText: async () => '{}',
    store: { save: async (r) => saved.push(r), list: async () => [] }, executors: { overwrite: async () => ({ sent: true, ok: true }) } });
  const device = { id: 'd', ...fixtureDevice() };
  const r = await runner.start({ device, methodId: 'overwrite', confirm: 'ERASE', expected: driveIdentity(device), verify: 'capacity' });
  assert.ok(r.jobId, r.error);
  assert.equal(saved[0].experimental, EXPERIMENTAL_NOTICE.nvme);
});

test('the Opal lock panel and its route carry the label in the one wording', async () => {
  const label = EXPERIMENTAL_NOTICE.nvme;
  assert.ok(readFileSync(new URL('../../ui/index.html', import.meta.url), 'utf8').includes(`<h3>Opal lock</h3><p class="erase-warn">${label}</p>`));
  const r = await handleTcgLock({ body: { action: 'status' }, device: { path: '/dev/nvme0n1' }, platform: 'linux', resolveController: async () => '/dev/nvme0', holdersOf: async () => ({}),
    readDiscovery: async () => ({ locking: { locked: false }, features: [{ code: '0x0203', decoded: { baseComId: 0x07fe } }] }) });
  assert.equal(r.body.experimental, label);
});
