// Claim wording. Behavior: every banner, claim level and
// method class comes from assurance.js claimFromResult and only from what the run recorded.
// Static: no other certificate, CLI, UI or executor string may say "verified", "Purge", "erased",
// "certified" and the like, except the explicit allowlist below.
import { MODULES, PAGE, TOOLS, where } from '../kits/source.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { claimFromResult } from '../../src/erase/assurance.js';
import { buildCertificate, certificateHtml } from '../../src/erase/certificate.js';
import { GUIDED } from '../../src/erase/erase-jobs.js';

const FORMAT = 'format-user-data';
const verifyOk = { passed: true, samples: 67, samplesOff: 0, markersLeft: 0, signatures: [], expect: 'zeros' };
const tcgOk = { sent: true, commandState: 'sent', ok: true, verify: { ...verifyOk, expect: 'any' }, markersWritten: true, tcgStatus: 0, sessionClosedByTPer: false, lockingBefore: { raw: 7, lockingEnabled: true, locked: true } };
const tcgPlan = { method: 'tcg-psid-revert', assurance: 'purge', deviceSupport: true };
const claim = (method, result, planEvidence = { method, assurance: method === 'overwrite' ? 'clear' : 'purge', deviceSupport: true }) => claimFromResult({ method, result, planEvidence });


test('"verified" only with a passing read-back; never for completed-unverified', () => {
  const cases = [
    [claim('sanitize-block', { sent: true, commandState: 'sent', ok: true, verify: verifyOk }), true],
    [claim('sanitize-block', { sent: true, commandState: 'sent', ok: true }), false],
    [claim('sanitize-block', { sent: true, commandState: 'sent', ok: false, verify: { ...verifyOk, passed: false, markersLeft: 1 } }), false],
    [claim(FORMAT, { sent: true, commandState: 'sent', ok: true }), false],
    [claim('overwrite', { sent: true, ok: true, verified: 'sample', mismatches: 0 }), true],
    [claim('overwrite', { sent: true, ok: true }), false],
  ];
  for (const [c, may] of cases) {
    const words = `${c.banner} ${c.assuranceText}`;
    assert.equal(/(?<!not )\bverified\b/i.test(words), may, words);
  }
  assert.equal(cases[1][0].outcome, 'completed-unverified'); assert.equal(cases[1][0].banner, 'Command completed; not verified');
  assert.equal(cases[3][0].outcome, 'completed-unverified', 'a clean drive completion alone is not a read-back');
});

test('Purge only with the route evidence (D14)', () => {
  const tcg = claimFromResult({ method: 'tcg-psid-revert', result: tcgOk, planEvidence: tcgPlan });
  assert.equal(tcg.methodClass, 'Purge'); assert.match(tcg.assuranceText, /Method category: Purge as named in NIST SP 800-88 Rev\. 1 Table A-8 \(superseded by Rev\. 2\)/);
  assert.match(tcg.assuranceText, /Not a certification or compliance statement; NAND state was not examined/);
  const noPurge = [
    ['locking not enabled before', { ...tcgOk, lockingBefore: { raw: 1, lockingEnabled: false, locked: false } }, tcgPlan],
    ['locking state missing', { ...tcgOk, lockingBefore: null }, tcgPlan],
    ['locking state unknown', { ...tcgOk, lockingBefore: { raw: null, lockingEnabled: null } }, tcgPlan],
    ['session closed by the TPer', { ...tcgOk, sessionClosedByTPer: true }, tcgPlan],
    ['Revert status not 0', { ...tcgOk, tcgStatus: null }, tcgPlan],
    ['planner did not count the Revert as an erase', tcgOk, { ...tcgPlan, deviceSupport: null }],
    ['no planner evidence', tcgOk, undefined],
    ['read-back failed', { ...tcgOk, ok: false, verify: { ...tcgOk.verify, passed: false } }, tcgPlan],
  ];
  for (const [why, result, plan] of noPurge) {
    const c = claimFromResult({ method: 'tcg-psid-revert', result, planEvidence: plan });
    assert.equal(c.methodClass, null, why); assert.ok(!/\bPurge\b/.test(`${c.banner} ${c.assuranceText}`), why);
  }
  // Sanitize and NVMe secure erase: every check passes, still no class, and the missing evidence is named.
  const san = claim('sanitize-crypto', { sent: true, commandState: 'sent', ok: true, verify: verifyOk, sanitizeFinal: 1, globalDataErased: true });
  assert.equal(san.outcome, 'logical-verified'); assert.equal(san.methodClass, null);
  assert.match(san.missing[0], /PREQ\/PRGD not requested/); assert.match(san.assuranceText, /^Method class not established: drive-reported purge/);
  const fmt = claim(FORMAT, { sent: true, commandState: 'sent', ok: true, verify: verifyOk });
  assert.equal(fmt.outcome, 'logical-verified'); assert.equal(fmt.methodClass, null);
  assert.match(fmt.missing[0], /erased the flash rather than deallocating/);
  for (const c of [san, fmt]) { assert.ok(c.missing.includes('independent-validation')); assert.ok(c.missing.includes('full-read-back')); }
});

test('overwrite: sampled, every block, capacity, failed, Clear only when every pass ran', () => {
  const win = { busType: 'NVMe', sent: true, ok: true, passes: 3, passesDone: 3, mismatches: 0 };
  const s = claim('overwrite', { ...win, verified: 'first and last 67108864 bytes, 64 random 4 KiB blocks' });
  assert.equal(s.banner, 'Logical erase verified (sampled)'); assert.equal(s.methodClass, 'Clear'); assert.ok(s.missing.includes('full-read-back'));
  const f = claim('overwrite', { ...win, verified: 'full' });
  assert.equal(f.banner, 'Logical erase verified (every block read back)'); assert.ok(!f.missing.includes('full-read-back'));
  assert.equal(claim('overwrite', { ...win, verified: 'capacity', capacity: { ok: true } }).banner, 'Logical erase verified (every block read back)');
  assert.equal(claim('overwrite', { ...win, ok: false, verified: 'capacity', capacity: { ok: false }, mismatches: 9 }).outcome, 'failed');
  assert.equal(claim('overwrite', { ...win, ok: false, verified: 'full', mismatches: 3 }).outcome, 'failed');
  // Linux wording of the same fields.
  const lin = { sent: true, ok: true, passes: 1, passesDone: 1, mismatches: 0 };
  assert.equal(claim('overwrite', { ...lin, verified: 'pass 1 (random): full' }).banner, 'Logical erase verified (every block read back)');
  assert.equal(claim('overwrite', { ...lin, verified: 'pass 1 (random): first and last 64 MiB, 64 random 4 KiB blocks' }).banner, 'Logical erase verified (sampled)');
  assert.equal(claim('overwrite', { ...lin, verified: 'pass 1 (random): every block, capacity check', capacity: { ok: true } }).banner, 'Logical erase verified (every block read back)');
  assert.equal(claim('overwrite', { ...lin, verified: 'pass 1 (random): every block, capacity check', capacity: { ok: null } }).outcome, 'failed', 'capacity verdict not ok: no claim even if ok was set');
  // Clear needs positive pass counts that match; missing counts never default upward.
  assert.equal(claim('overwrite', { sent: true, ok: true, verified: 'full', mismatches: 0 }).methodClass, null);
  assert.equal(claim('overwrite', { ...win, passesDone: 2, verified: 'full' }).methodClass, null);
  assert.equal(claim('overwrite', { ...win, verified: 'full', mismatches: undefined }).outcome, 'completed-unverified', 'no mismatch count: no read-back recorded');
});

test('not started, changed, unknown and unclassified results', () => {
  const ns = (r) => claim('sanitize-block', { commandState: 'not-sent', sent: false, ok: false, ...r });
  assert.equal(ns({ markersWritten: false }).banner, 'Erase not started; the drive was not changed');
  assert.equal(ns({ markersWritten: true, markersRestored: true }).banner, 'Erase not started; test blocks were written and restored');
  const changed = ns({ markersWritten: true, markersRestored: false, savedBlocks: 'C:\\x.markers.json' });
  assert.equal(changed.outcome, 'not-started-changed'); assert.equal(changed.tone, 'fail');
  assert.ok(!/not started; the drive was not changed/.test(changed.banner)); assert.match(changed.banner, /WAS CHANGED/);
  assert.equal(claim('sanitize-block', { commandState: 'refused', sent: false, markersWritten: true }).outcome, 'not-started-changed', 'restore not recorded: changed');
  assert.match(ns({ markersWritten: null }).banner, /whether test blocks were written was not recorded/, 'unknown is not false');
  assert.match(claim(FORMAT, { sent: false }).banner, /not recorded/);
  assert.equal(claim('overwrite', { ok: false, error: 'refused' }).banner, 'Erase not started; the drive was not changed', 'an overwrite that never set sent wrote nothing');
  assert.equal(claim('sanitize-block', { commandState: 'unknown', sent: null }).banner, 'ERASE STATE UNKNOWN: the command may have run');
  assert.equal(claim('sanitize-block', { sent: null, ok: false, error: 'helper lost' }).outcome, 'unknown');
  assert.equal(claim('sanitize-block', { ok: true }).outcome, 'unknown', 'no state recorded at all');
  assert.equal(claim('overwrite', { ok: true }).banner, 'Result could not be classified; treat the erase as NOT done', 'ok without sent is not "not started"');
  assert.equal(claim('sanitize-block', { sent: null, commandState: 'sent', ok: true, verify: verifyOk }).outcome, 'unknown', 'sent: null wins over any commandState');
  assert.equal(claim('sanitize-block', { commandState: 'bogus', sent: true, ok: true }).banner, 'Result could not be classified; treat the erase as NOT done');
  assert.equal(claim('sanitize-block', { sent: true, commandState: 'sent', ok: false }).banner, 'ERASE FAILED or NOT VERIFIED');
  assert.equal(claim('sanitize-block', null).outcome, 'not-run'); assert.equal(claim('sanitize-block', { dryRun: true }).banner, 'No erase performed');
  for (const c of [ns({}), changed, claim('sanitize-block', null)]) assert.equal(c.methodClass, null);
});

test('certificates built per outcome carry the claim and never more', () => {
  const device = { model: 'M', serial: 'S' };
  const rows = [
    ['sanitize-block', { sent: true, commandState: 'sent', ok: true, verify: verifyOk }, 'logical-verified'],
    [FORMAT, { sent: true, commandState: 'sent', ok: true, verify: verifyOk }, 'logical-verified'],
    ['tcg-psid-revert', { ...tcgOk, lockingBefore: { raw: 1, lockingEnabled: false } }, 'logical-verified'],
    ['sanitize-block', { commandState: 'not-sent', sent: false, markersWritten: true, markersRestored: false }, 'not-started-changed'],
    ['sanitize-block', { commandState: 'unknown', sent: null }, 'unknown'],
  ];
  for (const [id, result, outcome] of rows) {
    const c = buildCertificate({ job: { id: 'j' }, device, method: { method: id, assurance: 'purge', deviceSupport: true }, result, now: () => new Date(0) });
    assert.equal(c.outcome, outcome); assert.equal(c.claim.methodClass, null, id);
    const h = certificateHtml(c);
    assert.ok(!/Method category: Purge/.test(h), id); assert.match(h, /Intended method class \(planner\)/);
    if (outcome !== 'logical-verified') assert.ok(!/(?<!not )\bverified\b/i.test(h.replace(/<[^>]+>/g, ' ')), `${id} ${outcome}`);
  }
});

// ---- Static scan -------------------------------------------------------------------------------

// String literal texts of a JavaScript file: '...', "...", and the text parts of `...` (expressions
// inside ${} are scanned as code, so their own literals count and identifiers do not). Comments and
// regular expression literals are skipped (the usual "previous token" rule for a slash).
function stringLiterals(src) {
  const out = []; let i = 0;
  const regexOk = (prev) => prev === '' || /[(,=:[!&|?{};+\-*%<>~^]$/.test(prev) || /\b(return|typeof|case|in|of|void|delete|throw)$/.test(prev);
  function code(stopAtBrace) {
    let depth = 0, prev = '';
    while (i < src.length) {
      const c = src[i], n = src[i + 1];
      if (c === '/' && n === '/') { while (i < src.length && src[i] !== '\n') i++; continue; }
      if (c === '/' && n === '*') { const e = src.indexOf('*/', i + 2); i = e < 0 ? src.length : e + 2; continue; }
      if (c === "'" || c === '"') { i++; let s = ''; while (i < src.length && src[i] !== c) { if (src[i] === '\\') { s += src[i + 1]; i += 2; continue; } if (src[i] === '\n') break; s += src[i++]; } i++; out.push(s); prev = 'x'; continue; }
      if (c === '`') { i++; template(); prev = 'x'; continue; }
      if (c === '/' && regexOk(prev)) { i++; let cls = false; while (i < src.length && src[i] !== '\n') { const d = src[i]; if (d === '\\') { i += 2; continue; } if (d === '[') cls = true; else if (d === ']') cls = false; else if (d === '/' && !cls) break; i++; } i++; while (/[a-z]/i.test(src[i] ?? '')) i++; prev = 'x'; continue; }
      if (stopAtBrace) { if (c === '{') depth++; else if (c === '}') { if (depth === 0) { i++; return; } depth--; } }
      if (!/\s/.test(c)) { prev = /[\w$]/.test(c) ? (/[\w$]$/.test(prev) ? prev + c : c) : c; }
      i++;
    }
  }
  function template() {
    let s = '';
    while (i < src.length) {
      const c = src[i];
      if (c === '\\') { s += src[i + 1]; i += 2; continue; }
      if (c === '`') { i++; break; }
      if (c === '$' && src[i + 1] === '{') { out.push(s); s = ''; i += 2; code(true); continue; }
      s += c; i++;
    }
    out.push(s);
  }
  code(false);
  return out;
}

// "Clear" (capital C, as a method class) is matched case-sensitively and not as part of a command or
// method name (Clear-Disk, Array.Clear, Locked.Clear()).
const WORDS = [/(?<!not )\bverified\b/i, /\bpurge\b/i, /\berased\b/i, /\bcertified\b/i, /certificate of sanitization/i, /\bcompliant\b/i, /\bsanitized to\b/i, /(?<![\w.-])Clear\b(?![-(])/];
// A field name inside generated PowerShell or JSON ($o.verified =, p.verified, "verified":) is data, not a claim.
// Prose such as "verified: x" is not exempt.
// An id such as an outcome name ('logical-verified') is matched by the hyphen before the word.
const fieldUse = (text, at, len) => /[.$-]/.test(text[at - 1] ?? '') || (/["']/.test(text[at - 1] ?? '') && /^["']\s*:/.test(text.slice(at + len)));

// Allowed hits: file, a stable substring that contains the hit, and why. Matched per hit: the word
// found must lie inside an occurrence of the text, so another claim word elsewhere in the same literal
// is still reported. Unused entries do not fail (the executor files change under other work).
const ALLOWED = [
  { file: /^win-.*\.js$|^glossary\.js$/, text: 'Global Data Erased', why: 'NVMe Sanitize Status field name (SSTAT bit 8)' },
  { file: /^linux-overwrite\.js$|^tools\/overwrite-win\.mjs$/, text: 'NIST SP 800-88 Clear; not Purge', why: 'preview (before any write): the intended level of the overwrite route; results take theirs from assurance.js overwriteAssurance' },
  { file: /^erase-ui\.js$/, text: 'Assurance stays NIST SP 800-88 Clear', why: 'planner route info before any erase: the intended level does not grow with the pass count' },
  { file: /^tools\/erase-win\.mjs$/, text: 'Global Data Erased', why: 'NVMe Sanitize Status field name' },
  { file: /^win-tcg\.js$/, text: 'may have erased itself', why: 'unknown-state warning: says the erase may or may not have happened' },
  { file: /^erase-exec\.js$/, text: 'erased pattern', why: 'the pattern a drive reports for erased blocks (DLFEAT)' },
  { file: /^erase-exec\.js$/, text: 'what erased blocks read as', why: 'says the drive does not report its erased-read pattern (DLFEAT)' },
  { file: /^(win|linux)-overwrite\.js$|^tools\/overwrite-(win|linux)\.mjs$/, text: 'not Purge', why: 'denies a Purge claim for overwrite' },
  { file: /^win-overwrite\.js$/, text: 'last pass verified (', why: 'executor message for its own read-back result; the certificate prints it as the executor message, the claim comes from assurance.js' },
  { file: /^tools\/overwrite-win\.mjs$/, text: 'one pass, per-run pattern, verified', why: 'CLI preview label of the overwrite route' },
  { file: /^erase-ui\.js$/, text: 'PURGE', why: 'planner method category badge on a route before any erase (intended level, not a result)' },
  { file: /^index\.html$/, text: 'PURGE: the drive is told to remove all user data itself', why: 'erase panel heading: explains the planner categories shown on routes before any erase' },
];
function allowedHit(list, file, lit, at, len) {
  return list.some((a) => {
    if (!a.file.test(file)) return false;
    for (let i = lit.indexOf(a.text); i >= 0; i = lit.indexOf(a.text, i + 1)) if (at >= i && at + len <= i + a.text.length) return true;
    return false;
  });
}

function scanFiles() {
  const root = [...MODULES, ...PAGE].filter((f) => f.endsWith('.js'));
  const pick = root.filter((f) => /^(certificate|report|erase-jobs|erase-exec|app|server|tcg-erase|encryption|glossary)\.js$|-ui\.js$|^win-.*\.js$|^linux-.*\.js$/.test(path.posix.basename(f)));
  return [...pick, ...TOOLS.filter((f) => f.endsWith('.mjs')), 'ui/index.html'];
}
// index.html: its text outside <script> elements, one literal per text run between tags.
const literalsOf = (file) => {
  const src = readFileSync(file, 'utf8');
  return file.endsWith('.html') ? src.replace(/<script[\s\S]*?<\/script>/gi, '').split(/<[^>]*>/).map((t) => t.trim()).filter(Boolean) : stringLiterals(src);
};

test('string-literal reader: strings and template text count; comments, regexes and ${} identifiers do not', () => {
  const lits = stringLiterals("// verified comment\nconst a = 'one', b = \"two\", r = /'x\"/g; const t = `three ${a.verified + 'four'} five`; /* six */ x = y / 2; z = '7';");
  assert.deepEqual(lits, ['one', 'two', 'three ', 'four', ' five', '7']);
});

test('allowlist matches per hit: a second claim word in an allowed literal is still a hit', () => {
  const list = [{ file: /^x\.js$/, text: 'Global Data Erased' }];
  const lit = 'Global Data Erased is set; the drive is erased';
  const hits = [...lit.matchAll(/\berased\b/gi)].filter((m) => !allowedHit(list, 'x.js', lit, m.index, m[0].length)).map((m) => m.index);
  assert.deepEqual(hits, [lit.lastIndexOf('erased')]);
  assert.ok(!allowedHit(list, 'y.js', lit, 12, 6), 'file must match');
  assert.ok(/(?<![\w.-])Clear\b(?![-(])/.test('NIST SP 800-88 Clear;') && !/(?<![\w.-])Clear\b(?![-(])/.test('Clear-Disk -Number 1') && !/(?<![\w.-])Clear\b(?![-(])/.test('Locked.Clear();'));
});

test('no claim words in certificate, CLI, UI or executor strings outside assurance.js and the allowlist', () => {
  const files = scanFiles();
  assert.ok(files.includes(where('certificate.js')) && files.includes(where('erase-ui.js')) && files.some((f) => f.startsWith('tools/')));
  assert.ok(files.includes(where('encryption.js')) && files.includes(where('glossary.js')));
  assert.ok(!files.includes(where('assurance.js')) && !files.includes(where('erase-plan.js')), 'assurance.js owns the words; the planner states intended levels');
  const hits = [];
  for (const file of files) {
    for (const lit of literalsOf(file)) {
      for (const w of WORDS) {
        const g = new RegExp(w.source, w.flags.includes('i') ? 'gi' : 'g');
        for (let m; (m = g.exec(lit));) {
          if (fieldUse(lit, m.index, m[0].length) || allowedHit(ALLOWED, file.startsWith('tools/') ? file : path.posix.basename(file), lit, m.index, m[0].length)) continue;
          hits.push(`${file}: "${m[0]}" in ${JSON.stringify(lit.slice(Math.max(0, m.index - 60), m.index + 60))}`);
        }
      }
    }
  }
  assert.deepEqual(hits, []);
});
