// Test helper: looks for a password, in every form passwordForms gives, in everything a flow hands out: what it
// prints, records, saved blocks, reports, certificates, errors (message and stack) and the job folder on disk.
// The password file and the secret channel are the only places allowed to hold it.
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { inspect } from 'node:util';
import { buildCertificate, certificateHtml } from '../../src/erase/certificate.js';
import { passwordForms } from '../../src/ata/ata-secret.js';

const formsOf = new Map();
const needles = (password) => {
  if (!formsOf.has(password)) formsOf.set(password, passwordForms(password));
  return formsOf.get(password);
};

export function findPassword(haystack, password) {
  const bytes = Buffer.isBuffer(haystack) ? haystack : Buffer.from(String(haystack), 'utf8');
  return needles(password).some((n) => bytes.includes(n));
}

export function searcher() {
  let places = 0;
  const written = [];
  const printed = [];
  const originals = [process.stdout.write, process.stderr.write, console.log, console.error, console.warn, console.info, console.debug];
  // Nothing in the flow or its adapter prints; whatever does is kept and searched. The test runner's own
  // reporting goes through process.stdout as buffers and passes on.
  for (const name of ['log', 'error', 'warn', 'info', 'debug']) console[name] = (...args) => { printed.push(args.map((a) => inspect(a)).join(' ')); };
  for (const stream of [process.stdout, process.stderr]) {
    const real = stream.write.bind(stream);
    stream.write = (chunk, ...rest) => { if (typeof chunk === 'string') printed.push(chunk); return real(chunk, ...rest); };
  }
  const root = mkdtempSync(path.join(tmpdir(), 'fe-search-'));

  const look = (what, text, passwords, label) => {
    places++;
    for (const pw of passwords) assert.equal(findPassword(text, pw), false, `${label}: a password is in ${what}`);
  };

  return {
    places: () => places,
    summary: () => `places searched for a password: ${places}`,
    // Keeps every record and saved-block write as it is made, and every error the interface passes back.
    watch(io, b) {
      written.length = 0;
      return {
        ...io,
        writeRecord: (record) => { written.push(['a job record write', JSON.stringify(record)]); return io.writeRecord(record); },
        saveOriginals: (key, blocks) => { written.push(['a saved-blocks write', Buffer.concat(blocks.map((x) => Buffer.from(x.data, 'base64')))]); return io.saveOriginals(key, blocks); },
      };
    },
    results(b, reports, passwords, label) {
      for (const [what, text] of written.splice(0)) look(what, text, passwords, label);
      for (const report of reports) {
        const method = { id: report.method ?? 'ata-security-erase' };
        const certificate = buildCertificate({ job: { id: 'job' }, device: { serial: 'SIMSATA0001' }, method, result: report });
        look('a report', JSON.stringify(report), passwords, label);
        look('a report as printed', inspect(report, { depth: 9 }), passwords, label);
        look('a certificate', JSON.stringify(certificate) + certificateHtml(certificate), passwords, label);
      }
      for (const text of printed.splice(0)) look('printed output', text, passwords, label);
      // The job folder as the interface would hold it, on disk.
      const folder = path.join(root, 'jobs');
      rmSync(folder, { recursive: true, force: true });
      mkdirSync(folder, { recursive: true });
      for (const [id, record] of b.storage.records) writeFileSync(path.join(folder, `${id}.json`), JSON.stringify(record));
      for (const [key, blocks] of b.storage.originals) writeFileSync(path.join(folder, `${key}.blocks.json`), JSON.stringify(blocks));
      for (const name of readdirSync(folder)) look(`the job folder file ${name}`, readFileSync(path.join(folder, name)), passwords, label);
    },
    error(error, passwords, label) {
      look('an error message', String(error?.message), passwords, label);
      look('an error stack', String(error?.stack), passwords, label);
    },
    close() {
      [process.stdout.write, process.stderr.write, console.log, console.error, console.warn, console.info, console.debug] = originals;
      rmSync(root, { recursive: true, force: true });
    },
  };
}
