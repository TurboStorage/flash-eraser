// SATA on Windows from the page to the helper script: every method, and a refused SET PASSWORD. Simulated drive only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { passwordForms } from '../../src/ata/ata-secret.js';
import { filesText, openWindow, wiringBench } from '../kits/drive-wiring-test-kit.js';
import { skip } from '../kits/win-ata-test-kit.js';

const ATA = ['ata-security-erase', 'ata-security-erase-enhanced', 'ata-sanitize-block', 'ata-sanitize-crypto', 'ata-sanitize-overwrite'];

function noPassword(passwords, ...texts) {
  const all = Buffer.from(texts.join('\n'), 'latin1');
  for (const p of passwords) for (const form of passwordForms(p)) assert.equal(all.includes(form), false, `the password is in an answer or a file: ${form.toString('latin1')}`);
}

for (const method of ATA) {
  test(`${method} (Windows): from the page to a certificate`, { skip }, async (t) => {
    const b = wiringBench(t, 'ata-win');
    const w = await openWindow(t, b.make());
    const r = await w.erase(method);
    assert.equal(r.status, 202, r.text);
    const { st, passwords } = await w.finish(r.json.jobId);
    assert.equal(st.state, 'passed', JSON.stringify(st.result));
    const cert = (await w.send(`/api/erase/certificate?id=${r.json.jobId}&format=json`, 'erase')).json;
    assert.equal(cert.method.id, method);
    assert.equal(cert.sata.identifySerial, 'SIMSATA0001');
    await w.send('/api/erase/jobs', 'erase');
    assert.equal(passwords.length > 0, method.startsWith('ata-security'), 'only Security Erase sets a password');
    noPassword(passwords.map((p) => p.password), ...w.seen, filesText(b.bench), filesText(b.root), b.bench.rig.output.join('\n'));
  });
}

test('Windows refuses SET PASSWORD: not passed, the drive unchanged, the file and the held password gone', { skip }, async (t) => {
  const b = wiringBench(t, 'ata-win', {}, { fault: (e) => (e.regs?.command === 0xf1 ? { code: 5, notRun: true } : null) });
  const w = await openWindow(t, b.make());
  const before = b.bench.sim.state().security;
  const r = await w.erase('ata-security-erase');
  assert.equal(r.status, 202, r.text);
  const { st, passwords } = await w.finish(r.json.jobId);
  assert.notEqual(st.state, 'passed');
  assert.equal(b.bench.sim.state().security, before);
  assert.match(st.result.error, /error 5/);
  assert.match(st.result.error, /Linux/);
  assert.equal(passwords.length, 1);
  assert.equal(existsSync(passwords[0].file), false, 'the password file is removed');
  assert.equal((await w.password(r.json.jobId)).error, 'No password is held for this job.');
  const reached = st.live.stages.map((x) => x.id).filter((x) => !['restore', 'finish'].includes(x));
  assert.equal(reached.at(-1), 'password', reached.join());
});
