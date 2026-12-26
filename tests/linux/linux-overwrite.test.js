import test from 'node:test';
import assert from 'node:assert/strict';
import { patternAt, checkTarget, overwriteLinux } from '../../src/linux/linux-overwrite.js';

test('pattern is the Windows overwrite stream (same bytes as the BigInt reference), seekable by block', async () => {
  const { patternBlock } = await import('../../src/windows/win-overwrite.js');
  assert.ok(patternAt(7n, 0, 8192).subarray(4096).equals(patternBlock(7n, 1)));
  assert.ok(patternAt(7n, 4096 * 1000, 4096).equals(patternBlock(7n, 1000)));
  assert.throws(() => patternAt(7n, 3, 4096), /aligned/);
});

const disk = (over = {}) => ({ path: '/dev/nvme1n1', model: 'T1', serial: 'S100', size: 9 << 20, system: false, boot: false, volumes: [], kernelDeviceNumber: '259:1', topology: { holders: [] }, ...over });

test('target checks: one serial match, whole disk, not system, not mounted', () => {
  assert.deepEqual(checkTarget([disk()], 'S100').blockers, []);
  assert.match(checkTarget([disk(), disk()], 'S100').error, /found 2/);
  assert.match(checkTarget([disk({ system: true })], 'S100').blockers.join(), /system/);
  assert.match(checkTarget([disk({ path: '/dev/nvme1n1p1' })], 'S100').blockers.join(), /whole-disk/);
  assert.match(checkTarget([disk({ volumes: [{ path: '/dev/nvme1n1p1', mountpoints: ['/data'] }] })], 'S100').blockers.join(), /Unmount/);
});

function memDevice(size, { corruptAt = null } = {}) {
  const mem = Buffer.alloc(size); let flags = null, closed = false;
  return { mem, flagsSeen: () => flags, closed: () => closed,
    open: async (p, f) => { flags = f; return {
      stat: async () => ({ rdev: 0x10301n }),
      write: async (buf, o, n, pos) => { buf.copy(mem, pos, o, o + n); return { bytesWritten: n }; },
      read: async (buf, o, n, pos) => { mem.copy(buf, o, pos, pos + n); if (corruptAt != null && pos <= corruptAt && corruptAt < pos + n) buf[o + corruptAt - pos] ^= 1; return { bytesRead: n }; },
      sync: async () => {}, close: async () => { closed = true; } }; } };
}

test('execute: preview by default, exact confirmation, root, O_EXCL, full write, cache drop, verify', async () => {
  const dev = memDevice(9 << 20), execs = [];
  const deps = { discover: async () => [disk()], open: dev.open, exec: async (...a) => { execs.push(a); return {}; }, isRoot: () => true, seed: 7n, random: () => 0.5 };
  const p = await overwriteLinux('S100', { deps });
  assert.equal(p.dryRun, true); assert.equal(p.confirmWith, 'ERASE');
  await assert.rejects(overwriteLinux('S100', { execute: true, expected: { serial: 'OTHER' }, deps }), /different drive/);
  assert.match((await overwriteLinux('S100', { execute: true, expected: { anySerial: 'S100' }, deps: { ...deps, isRoot: () => false } })).error, /root/);
  const r = await overwriteLinux('S100', { execute: true, expected: { anySerial: 'S100' }, samples: 16, deps });
  assert.equal(r.ok, true); assert.equal(r.written, 9 << 20); assert.equal(r.mismatches, 0);
  assert.ok(dev.mem.equals(patternAt(7n, 0, 9 << 20)), 'every byte holds the pattern');
  assert.deepEqual(execs[0].slice(0, 2), ['blockdev', ['--flushbufs', '/dev/nvme1n1']]);
  const { constants } = await import('node:fs');
  assert.equal(dev.flagsSeen() & constants.O_EXCL, constants.O_EXCL); assert.equal(dev.closed(), true);
});

test('verify catches a block that does not hold the pattern; EBUSY refuses before writing', async () => {
  const dev = memDevice(9 << 20, { corruptAt: 3 << 20 });
  const deps = { discover: async () => [{ ...disk(), bus: 'nvme' }], open: dev.open, exec: async () => ({}), isRoot: () => true, seed: 1n,
    selfTestPoll: async () => ({ status: 'reported', identity: { result: 'match' }, log: { current: 'none', results: [] } }) };
  const r = await overwriteLinux('S100', { execute: true, expected: { anySerial: 'S100' }, verify: 'full', deps });
  assert.equal(r.ok, false); assert.equal(r.mismatches, 1);
  const busy = await overwriteLinux('S100', { execute: true, expected: { anySerial: 'S100' }, deps: { ...deps, open: async () => { const e = new Error('busy'); e.code = 'EBUSY'; throw e; } } });
  assert.equal(busy.sent, false); assert.match(busy.error, /exclusive open refused: EBUSY/);
  // A result's assurance names Clear only when every pass was written and read back; the preview keeps the route's level.
  for (const x of [r, busy]) { assert.doesNotMatch(x.assurance, /\bClear\b/, JSON.stringify(x.assurance)); assert.match(x.assurance, /No method class/); }
  const good = await overwriteLinux('S100', { execute: true, expected: { anySerial: 'S100' }, verify: 'full', deps: { ...deps, open: memDevice(9 << 20).open } });
  assert.equal(good.ok, true, good.error); assert.match(good.assurance, /Clear \(every pass written, last pass read back\); not Purge/);
  assert.match((await overwriteLinux('S100', { deps })).assurance, /NIST SP 800-88 Clear; not Purge/, 'preview: the intended level');
  // A drive whose connection is not known may hide sectors: no class, before and after.
  const unknown = { ...deps, discover: async () => [{ ...disk(), bus: undefined }] };
  const plain = await overwriteLinux('S100', { execute: true, expected: { anySerial: 'S100' }, verify: 'full', deps: { ...unknown, open: memDevice(9 << 20).open } });
  assert.equal(plain.ok, true, plain.error);
  for (const x of [plain, await overwriteLinux('S100', { deps: unknown })]) { assert.match(x.assurance, /^No method class: .*hides sectors/); assert.doesNotMatch(x.assurance, /\bClear\b/); }
});

test('a disk whose size is not a multiple of 4 KiB gets its tail written and verified', async () => {
  const size = (9 << 20) + 1536, mem = Buffer.alloc(size, 0xaa);
  const fh = { stat: async () => ({ rdev: 0x10301n }), write: async (b, o, n, pos) => { b.copy(mem, pos, o, o + n); return { bytesWritten: n }; }, read: async (b, o, n, pos) => { mem.copy(b, o, pos, pos + n); return { bytesRead: n }; }, sync: async () => {}, close: async () => {} };
  const d = { kernelDeviceNumber: '259:1', path: '/dev/sdz', serial: 'TAIL1', model: 'M', size, volumes: [], topology: { holders: [] } };
  const r = await overwriteLinux('TAIL1', { execute: true, expected: { anySerial: 'TAIL1' }, verify: 'full', deps: { discover: async () => [d], open: async () => fh, exec: async () => ({}), isRoot: () => true, seed: 5n } });
  assert.equal(r.ok, true, r.error); assert.equal(r.scanSeed, '5');
  assert.ok(mem.subarray(0, size - 1536).equals(patternAt(5n, 0, size - 1536)));
  assert.ok(mem.subarray(size - 1536).equals(patternAt(5n, size - 1536 - ((size - 1536) % 4096) + 0, 4096).subarray(0, 1536)) || !mem.subarray(size - 1536).every((v) => v === 0xaa), 'the tail no longer holds old data');
  assert.ok(!mem.subarray(size - 1536).every((v) => v === 0xaa));
});

// Overwrite standards on Linux: every pass reaches the disk, seeds per pass as on Windows, last pass verified.
const stdDisk = (size) => ({ path: '/dev/sdy', serial: 'STD1', kernelDeviceNumber: '259:1', model: 'M', size, volumes: [], topology: { holders: [] } });
function snapDevice(size) {
  const mem = Buffer.alloc(size, 0x5a), snaps = [];
  const fh = { stat: async () => ({ rdev: 0x10301n }), write: async (b, o, n, pos) => { b.copy(mem, pos, o, o + n); return { bytesWritten: n }; }, read: async (b, o, n, pos) => { mem.copy(b, o, pos, pos + n); return { bytesRead: n }; }, sync: async () => {}, close: async () => {} };
  return { mem, snaps, deps: (over = {}) => ({ discover: async () => [stdDisk(size)], open: async () => fh, exec: async () => ({}), isRoot: () => true, afterPass: async () => { snaps.push(Buffer.from(mem)); }, ...over }) };
}

test('passPlan: random passes use passSeed at their position in the whole list; patterns keep their bytes', async () => {
  const { passPlan } = await import('../../src/linux/linux-overwrite.js'), { passSeed } = await import('../../src/windows/win-overwrite.js');
  const ece = passPlan('dod-5220-22-m-ece', 9n);
  assert.deepEqual(ece.map((p) => p.label), ['0x00', '0xFF', 'random', 'random', '0x00', '0xFF', 'random']);
  assert.equal(ece[2].seed, passSeed(9n, 3)); assert.equal(ece[3].seed, passSeed(9n, 4)); assert.equal(ece[6].seed, passSeed(9n, 7));
  assert.equal(passPlan('nist-800-88-clear', 9n)[0].seed, 9n, 'a one-pass run keeps the run seed');
  assert.throws(() => passPlan('nope', 1n), /unknown standard/);
});

test('passBytes: a 3-byte pattern keeps its phase across chunks on a size not divisible by 3, 4 KiB or 4 MiB', async () => {
  const { passBytes, CHUNK } = await import('../../src/linux/linux-overwrite.js');
  const size = CHUNK * 2 + 4097, at = passBytes({ random: false, bytes: [0x92, 0x49, 0x24] }, size), out = [];
  for (let off = 0; off < size; off += CHUNK) out.push(Buffer.from(at(off, Math.min(CHUNK, size - off))));
  const all = Buffer.concat(out); assert.equal(all.length, size);
  for (const i of [0, 1, 2, CHUNK - 1, CHUNK, CHUNK + 1, size - 1]) assert.equal(all[i], [0x92, 0x49, 0x24][i % 3], `byte ${i}`);
});

test('ECE (7 passes) on a disk with a tail: each pass lands whole, pass 7 is passSeed(S, 7), scanSeed is that seed', async () => {
  const { passSeed, patternBlock } = await import('../../src/windows/win-overwrite.js');
  const size = (9 << 20) + 1536, dev = snapDevice(size), progress = new Set();
  const r = await overwriteLinux('STD1', { execute: true, expected: { anySerial: 'STD1' }, verify: 'full', standard: 'dod-5220-22-m-ece', deps: dev.deps({ seed: 11n, onProgress: (p) => progress.add(`${p.pass}/${p.passes}`) }) });
  assert.equal(r.ok, true, r.error); assert.equal(r.passes, 7); assert.equal(r.passesDone, 7); assert.equal(dev.snaps.length, 7);
  assert.equal(progress.size, 7); assert.ok(progress.has('7/7'));
  assert.ok(dev.snaps[0].every((v) => v === 0x00)); assert.ok(dev.snaps[1].every((v) => v === 0xff)); assert.ok(dev.snaps[4].every((v) => v === 0x00));
  assert.ok(dev.snaps[2].subarray(0, 4096).equals(patternBlock(passSeed(11n, 3), 0)));
  assert.ok(dev.snaps[3].subarray(4096 * 5, 4096 * 6).equals(patternBlock(passSeed(11n, 4), 5)));
  assert.ok(dev.mem.subarray(4096 * 100, 4096 * 101).equals(patternBlock(passSeed(11n, 7), 100)));
  assert.ok(dev.mem.subarray(size - 1536).equals(patternBlock(passSeed(11n, 7), (size - 1536) / 4096 | 0).subarray(0, 1536)), 'tail holds pass 7');
  assert.equal(r.scanSeed, passSeed(11n, 7).toString()); assert.equal(r.scanPattern, undefined);
  assert.match(r.steps.join('\n'), /pass 7 of 7 \(random\)/); assert.match(r.verified, /^pass 7 \(random\): full/);
});

test('a standard that ends on a pattern (BSI VSITR) verifies that pattern and returns scanPattern, not scanSeed', async () => {
  const size = (5 << 20) + 512, dev = snapDevice(size);
  const r = await overwriteLinux('STD1', { execute: true, expected: { anySerial: 'STD1' }, standard: 'bsi-vsitr', samples: 8, deps: dev.deps({ seed: 3n, random: () => 0.25 }) });
  assert.equal(r.ok, true, r.error); assert.equal(r.passesDone, 7); assert.equal(r.scanSeed, undefined); assert.deepEqual(r.scanPattern, [0xaa]);
  assert.ok(dev.mem.every((v) => v === 0xaa)); assert.ok(dev.snaps[5].every((v) => v === 0xff));
  const bad = snapDevice(size), deps = bad.deps({ afterPass: async (p) => { if (p === 7) bad.mem[size - 1] = 0; } });
  const r2 = await overwriteLinux('STD1', { execute: true, expected: { anySerial: 'STD1' }, standard: 'bsi-vsitr', verify: 'full', deps });
  assert.equal(r2.ok, false); assert.equal(r2.mismatches, 1);
});

test('dry run names the standard and its passes; unknown standard refused; CLI --standard', async () => {
  const p = await overwriteLinux('STD1', { standard: 'gutmann', deps: { discover: async () => [stdDisk(1 << 30)] } });
  assert.equal(p.dryRun, true); assert.equal(p.passes, 35); assert.equal(p.standardSummary.passes, 35);
  await assert.rejects(overwriteLinux('STD1', { standard: 'nope', deps: { discover: async () => [stdDisk(1 << 30)] } }), /unknown standard/);
  const cli = await import('../../tools/overwrite-linux.mjs');
  assert.equal(cli.parseArgs(['--serial', 'X']).standard, 'nist-800-88-clear');
  assert.equal(cli.parseArgs(['--serial', 'X', '--standard', 'schneier']).standard, 'schneier');
  assert.throws(() => cli.parseArgs(['--serial', 'X', '--standard', 'nope']), /--standard: list/);
  const lines = []; const list = await cli.main(['--standard', 'list'], { platform: 'win32', out: (s) => lines.push(s) });
  assert.equal(list.length, 11); assert.equal(list.find((s) => s.id === 'gutmann').passes, 35);
  const dry = await cli.main(['--serial', 'STD1', '--standard', 'dod-5220-22-m'], { platform: 'linux', out: () => {}, deps: { discover: async () => [stdDisk(1 << 30)] } });
  assert.equal(dry.passes, 3); assert.equal(dry.dryRun, true);
});

test('verify capacity: needs a random last pass; scans every block and classes the mismatches it reads back', async () => {
  const { streamBlock } = await import('../../src/erase/overwrite-stream.js');
  await assert.rejects(overwriteLinux('STD1', { verify: 'capacity', standard: 'zeros', deps: { discover: async () => [stdDisk(1 << 20)] } }), /last pass is random/);
  await assert.rejects(overwriteLinux('STD1', { verify: 'bogus', deps: { discover: async () => [stdDisk(1 << 20)] } }), /verify:/);
  const size = 8 << 20, dev = snapDevice(size), scans = [];
  // After the write, block 3 is made to hold block 700's data (a misdirected write).
  const scan = async (target, opts) => { scans.push([target, opts]); return { length: size, MismatchBlocks: 1, FirstMismatches: [3 * 4096], CellMismatch: [1, 0, 0, 0], UnreadableSectors: 0, Seconds: 0.1, BytesRead: size }; };
  const r = await overwriteLinux('STD1', { execute: true, expected: { anySerial: 'STD1' }, verify: 'capacity', deps: dev.deps({ seed: 21n, scan, afterPass: async () => { streamBlock(21n, 700).copy(dev.mem, 3 * 4096); } }) });
  assert.equal(scans[0][0], '/dev/sdy'); assert.equal(scans[0][1].expect, 'seed'); assert.equal(scans[0][1].seed, 21n);
  assert.equal(r.ok, false); assert.equal(r.capacity.verdict, 'misdirected'); assert.deepEqual(r.capacity.misdirected[0], { at: 3 * 4096, holdsDataFor: 700 * 4096 });
  assert.match(r.steps.at(-1), /capacity check: misdirected/);
  const honest = snapDevice(size), r2 = await overwriteLinux('STD1', { execute: true, expected: { anySerial: 'STD1' }, verify: 'capacity',
    deps: honest.deps({ seed: 21n, scan: async () => ({ length: size, MismatchBlocks: 0, FirstMismatches: [], CellMismatch: [0, 0], UnreadableSectors: 0, Seconds: 0.1, BytesRead: size }) }) });
  assert.equal(r2.ok, true); assert.equal(r2.capacity.verdict, 'ok');
  const cli = await import('../../tools/overwrite-linux.mjs');
  assert.equal(cli.parseArgs(['--serial', 'X', '--verify', 'capacity']).verify, 'capacity');
  assert.throws(() => cli.parseArgs(['--serial', 'X', '--verify', 'capacity', '--standard', 'bsi-vsitr']), /last pass is random/);
});

test('capacity check: scan limited to whole 4 KiB blocks, tail checked through the handle, failed reads classed unreadable', async () => {
  const { capacityCheckLinux } = await import('../../src/linux/linux-overwrite.js');
  const size = (8 << 20) + 1536, dev = snapDevice(size), scans = [];
  const scan = async (t, opts) => { scans.push(opts); return { length: opts.length, MismatchBlocks: 0, FirstMismatches: [], CellMismatch: [0, 0], UnreadableSectors: 0, Seconds: 0, BytesRead: opts.length }; };
  const r = await overwriteLinux('STD1', { execute: true, expected: { anySerial: 'STD1' }, verify: 'capacity', deps: dev.deps({ seed: 8n, scan, afterPass: async () => { dev.mem[size - 1] ^= 1; } }) });
  assert.equal(scans[0].length, 8 << 20, 'a device scan never ends on a partial block');
  assert.equal(r.capacity.tail.bytes, 1536); assert.equal(r.capacity.tail.ok, false); assert.equal(r.capacity.verdict, 'corrupt'); assert.equal(r.ok, false);
  const good = snapDevice(size), r2 = await overwriteLinux('STD1', { execute: true, expected: { anySerial: 'STD1' }, verify: 'capacity', deps: good.deps({ seed: 8n, scan }) });
  assert.equal(r2.capacity.tail.ok, true); assert.equal(r2.ok, true);
  // A fake drive that errors on reads past 4 MiB: the sample reads there are unreadable, the verdict is missing.
  const fh = { read: async (b, o, n, pos) => { if (pos >= 4 << 20) { const e = new Error('EIO'); e.code = 'EIO'; throw e; } return { bytesRead: n }; } };
  const c = await capacityCheckLinux('/dev/sdy', { fh, size: 8 << 20, seed: 1n,
    scan: async () => ({ length: 8 << 20, MismatchBlocks: 1024, FirstMismatches: [4 << 20], CellMismatch: [0, 1], UnreadableSectors: 8192, Seconds: 0, BytesRead: 8 << 20 }) });
  assert.equal(c.verdict, 'missing'); assert.ok(c.classes.unreadable > 0); assert.equal(c.unreadableSectors, 8192);
});

test('NVMe: a running self-test blocks the overwrite before the exclusive open; an unread log refuses the preview and the execute', async () => {
  const nvme = { ...stdDisk(1 << 20), path: '/dev/nvme1n1', bus: 'NVMe' };
  let opened = false; const polled = [];
  const deps = { discover: async () => [nvme], open: async () => { opened = true; throw new Error('must not open'); }, isRoot: () => true,
    selfTestPoll: async (d, o) => { polled.push(o.platform); return { status: 'reported', identity: { result: 'match' }, log: { current: 'extended', currentPercent: 70, results: [] } }; } };
  const r = await overwriteLinux('STD1', { execute: true, expected: { anySerial: 'STD1' }, deps });
  assert.equal(r.sent, false); assert.match(r.refused.join(), /extended self-test is running \(70%\)/); assert.equal(opened, false); assert.deepEqual(polled, ['linux']);
  const p = await overwriteLinux('STD1', { deps: { ...deps, selfTestPoll: async () => ({ status: 'unavailable', reason: 'Permission denied' }) } });
  assert.equal(p.sent, false); assert.match(p.refused.join(), /not read \(Permission denied\), so a running self-test could not be ruled out/);
  const x = await overwriteLinux('STD1', { execute: true, expected: { anySerial: 'STD1' }, deps: { ...deps, selfTestPoll: async () => ({ status: 'unavailable', reason: 'Permission denied' }) } });
  assert.equal(x.sent, false); assert.match(x.refused.join(), /not read \(Permission denied\)/); assert.equal(opened, false);
});

test('a drive reporting "write through" gets a warning: Linux sends it no cache flush on fsync', async () => {
  const { writeCacheNote, WRITE_THROUGH_NOTE } = await import('../../src/linux/linux-overwrite.js');
  const read = (v) => async (p) => { assert.equal(p, '/sys/block/sdy/queue/write_cache'); return `${v}\n`; };
  assert.equal(await writeCacheNote('/dev/sdy', read('write through')), WRITE_THROUGH_NOTE);
  assert.equal(await writeCacheNote('/dev/sdy', read('write back')), null);
  assert.equal(await writeCacheNote('/dev/sdy', async () => { throw new Error('ENOENT'); }), null, 'unreadable: no claim either way');
  assert.equal(await writeCacheNote('/dev/../etc', read('write through')), null, 'only plain device names');
  const p = await overwriteLinux('STD1', { deps: { discover: async () => [stdDisk(1 << 20)], readFile: read('write through') } });
  assert.equal(p.dryRun, true); assert.ok(p.warnings.includes(WRITE_THROUGH_NOTE));
});

test('a progress file that cannot be written does not stop the overwrite, and is said once', async () => {
  const { runLinuxOverwrite } = await import('../../src/linux/linux-overwrite.js');
  const dev = snapDevice(1 << 20);
  let tried = 0;
  const r = await runLinuxOverwrite('STD1', { expected: { anySerial: 'STD1' }, verify: 'full', standard: 'nist-800-88-clear', progressPath: '/nowhere/p.json', deps: dev.deps({ seed: 11n, writeFile: async () => { tried++; throw Object.assign(new Error('no'), { code: 'ENOTDIR' }); } }) });
  assert.equal(tried >= 1, true);
  assert.equal(r.ok, true, r.result);
  assert.match(r.result, /could not be written \(ENOTDIR\)/);
  assert.equal(r.warnings.filter((w) => /could not be written/.test(w)).length, 1);
});

test('the overwrite holds the mark while it writes and releases it; a preview takes none', async () => {
  const dev = snapDevice(1 << 20);
  let held = 0, taken = 0;
  const mark = () => { held++; taken++; return { warning: null, add() {}, release: () => { held--; } }; };
  const writingHeld = [];
  await overwriteLinux('STD1', { deps: dev.deps({ mark }) });
  assert.equal(taken, 0);
  const r = await overwriteLinux('STD1', { execute: true, expected: { anySerial: 'STD1' }, verify: 'full', standard: 'nist-800-88-clear', deps: dev.deps({ mark, seed: 3n, afterPass: async () => { writingHeld.push(held); } }) });
  assert.equal(r.ok, true, r.error);
  assert.deepEqual([writingHeld, held, taken], [[1], 0, 1]);
});

test('a first exclusive open that fails as busy is tried once more before the overwrite gives up', async () => {
  let opens = 0;
  const open = async () => { opens++; throw Object.assign(new Error('busy'), { code: 'EBUSY' }); };
  const r = await overwriteLinux('S100', { execute: true, expected: { anySerial: 'S100' }, deps: { discover: async () => [disk()], exec: async () => ({}), isRoot: () => true, open } });
  assert.match(r.error, /exclusive open refused: EBUSY/);
  assert.equal(opens, 2);
});

test('with the exclusive handle open the drive is read again: a change or a failed read writes nothing', async () => {
  const other = { rdev: 0x10302n };
  for (const [name, later, stat, why] of [
    ['another serial', [disk({ serial: 'OTHER' })], null, /found 0 drives/],
    ['another size', [disk({ size: 10 << 20 })], null, /different drive|size/],
    ['now the system disk', [disk({ system: true })], null, /system or boot disk/],
    ['mounted meanwhile', [disk({ volumes: [{ path: '/dev/nvme1n1p1', mountpoints: ['/data'] }] })], null, /Unmount/],
    ['listing fails', new Error('lsblk failed'), null, /could not be read again \(lsblk failed\)/],
    ['the handle is another device', [disk()], async () => other, /opened device is 259:2/],
    ['the handle cannot be read', [disk()], async () => { throw Object.assign(new Error('x'), { code: 'EIO' }); }, /could not be read again \(EIO\)/],
    ['no device number listed', [disk({ kernelDeviceNumber: null })], null, /259:1|unknown/],
  ]) {
    let opened = false, written = 0;
    const fh = { stat: stat ?? (async () => ({ rdev: 0x10301n })), write: async (b, o, n) => { written++; return { bytesWritten: n }; }, read: async (b, o, n) => ({ bytesRead: n }), sync: async () => {}, close: async () => {} };
    const discover = async () => { if (!opened) return [disk()]; if (later instanceof Error) throw later; return later; };
    const r = await overwriteLinux('S100', { execute: true, expected: { anySerial: 'S100' }, deps: { discover, open: async () => { opened = true; return fh; }, exec: async () => ({}), isRoot: () => true, seed: 1n } });
    assert.equal(written, 0, name); assert.equal(r.sent, false, name); assert.match(r.error, why, name);
  }
});
