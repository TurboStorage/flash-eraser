// The mark of a job at work (linux-at-work.js), with files in temporary folders.
import { ROOT, where } from '../kits/source.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { pathToFileURL } from 'node:url';
import { AT_WORK_TEXT, atWorkRefusal, busyForErase, holdAtWork, otherAtWork, refuseAtWork, linkedPath, startTime, wholeDisk } from '../../src/linux/linux-at-work.js';

const DISK = { path: '/dev/sdb', serial: 'S-1234', reportedUniqueId: '0x5000AAAA' };
const linuxRoot = process.platform === 'linux' && process.getuid?.() === 0;
// On Windows owners and modes are not what they are on Linux: the folder and files are shown as root's own.
const shown = process.platform === 'linux' ? fs : { ...fs, lstatSync: (p) => { const s = fs.lstatSync(p); return Object.assign(s, { mode: s.mode & ~0o022 }); } };
function folder(t) {
  const top = fs.mkdtempSync(path.join(tmpdir(), 'fe-atwork-'));
  t.after(() => fs.rmSync(top, { recursive: true, force: true }));
  return path.join(top, 'at-work');
}
const live = new Map([[10, 'a'], [20, 'b']]);
const as = (dir, pid, over = {}) => ({ dir, fs: shown, uid: process.getuid?.() ?? 0, pid, started: (p) => live.get(p) ?? null, ...over });

test('a mark is seen by another process under every name of the disk, not by its own, and ends with release', (t) => {
  const dir = folder(t), mark = holdAtWork(DISK, as(dir, 10));
  assert.equal(mark.warning, null);
  for (const disk of [{ serial: 's1234' }, { reportedUniqueId: '5000aaaa' }, { path: '/dev/sdb' }, { designator: '0x5000aaaa' }]) assert.equal(otherAtWork(disk, as(dir, 20)).atWork, true, JSON.stringify(disk));
  assert.equal(otherAtWork({ path: '/dev/sdc', serial: 'T' }, as(dir, 20)).atWork, false);
  assert.equal(otherAtWork(DISK, as(dir, 10)).atWork, false, 'the job itself');
  mark.add([{ path: '/dev/sdc', designator: 'unit2' }]);
  assert.equal(otherAtWork({ path: '/dev/sdc' }, as(dir, 20)).atWork, true);
  mark.release();
  assert.equal(otherAtWork(DISK, as(dir, 20)).atWork, false);
});

test('a mark whose process has ended, or whose number is another process now, does not count and is removed by the next job', (t) => {
  const dir = folder(t);
  holdAtWork(DISK, as(dir, 10));
  assert.equal(otherAtWork(DISK, as(dir, 20, { started: () => null })).atWork, false);
  assert.equal(otherAtWork(DISK, as(dir, 20, { started: () => 'later' })).atWork, false);
  holdAtWork({ path: '/dev/sdz' }, as(dir, 20, { started: (p) => (p === 20 ? 'b' : null) }));
  assert.equal(fs.readdirSync(dir).length, 1);
});

test('no folder means no job; a mark that cannot be read or set is a warning and nothing else', (t) => {
  const dir = folder(t);
  assert.deepEqual(otherAtWork(DISK, as(dir, 20)), { atWork: false, warning: null });
  holdAtWork(DISK, as(dir, 10));
  fs.writeFileSync(path.join(dir, 'x.json'), 'not a mark');
  assert.equal(otherAtWork(DISK, as(dir, 20)).atWork, true, 'the good one still counts');
  const other = otherAtWork({ serial: 'other' }, as(dir, 20));
  assert.equal(other.atWork, false); assert.match(other.warning, /could not be read/);
  const warned = [];
  assert.equal(atWorkRefusal({ serial: 'other' }, { ...as(dir, 20), warn: (w) => warned.push(w) }), null);
  assert.equal(warned.length, 1);
  const file = path.join(path.dirname(dir), 'a-file');
  fs.writeFileSync(file, '');
  const mark = holdAtWork(DISK, as(file, 10));
  assert.match(mark.warning, /could not be set/);
  mark.release();
});

test('a mark or a folder that another account owns or can write is not believed', (t) => {
  const dir = folder(t);
  holdAtWork(DISK, as(dir, 10));
  const theirs = as(dir, 20, { uid: (process.getuid?.() ?? 0) + 1 });
  const seen = otherAtWork(DISK, theirs);
  assert.equal(seen.atWork, false); assert.match(seen.warning, /root alone/);
  const writable = { ...shown, lstatSync: (p) => { const s = shown.lstatSync(p); if (p.endsWith('.json')) s.mode |= 0o002; return s; } };
  assert.equal(otherAtWork(DISK, as(dir, 20, { fs: writable })).atWork, false);
});

test('a command-line read is refused for a mark under another name of the disk it was given', async () => {
  const check = (d) => (d.serial === 'S' ? AT_WORK_TEXT : null);
  await assert.rejects(refuseAtWork({ path: '/dev/sdb' }, { find: async () => [{ path: '/dev/sdb', serial: 'S' }], check }), /at work on this disk/);
  await refuseAtWork({ path: '/dev/sdc' }, { find: async () => [{ path: '/dev/sdb', serial: 'S' }], check });
});

test('the start time of a process is read after its name; an ended one has none', () => {
  const stat = (state) => `12 (a ) name) ${state} ${Array.from({ length: 18 }, (_, i) => i).join(' ')} 4242 0 0`;
  assert.equal(startTime(12, () => stat('S')), '4242');
  assert.equal(startTime(12, () => stat('Z')), null);
  assert.equal(startTime(12, () => { throw new Error('gone'); }), null);
});

const holder = async (t, dir) => {
  const code = `const { holdAtWork } = await import(${JSON.stringify(pathToFileURL(path.join(ROOT, where('linux-at-work.js'))).href)});
    const m = holdAtWork(${JSON.stringify(DISK)}, { dir: ${JSON.stringify(dir)} }); console.log(m.warning ?? 'held'); setInterval(() => {}, 1000);`;
  const child = spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: ['ignore', 'pipe', 'inherit'] });
  t.after(() => child.kill('SIGKILL'));
  assert.equal(String((await once(child.stdout, 'data'))[0]).trim(), 'held');
  return child;
};

test('as root: a second process sees the mark, and it is gone when the holder is killed', { skip: linuxRoot ? false : 'needs Linux and root' }, async (t) => {
  const dir = folder(t), child = await holder(t, dir);
  assert.equal(otherAtWork(DISK, { dir }).atWork, true);
  assert.equal(fs.statSync(dir).mode & 0o777, 0o755);
  child.kill('SIGKILL');
  await once(child, 'exit');
  assert.equal(otherAtWork(DISK, { dir }).atWork, false);
});

test('as root: a mark that another account wrote is not believed', { skip: linuxRoot ? false : 'needs Linux and root' }, (t) => {
  const dir = folder(t);
  fs.mkdirSync(dir, { mode: 0o755 });
  const file = path.join(dir, `${process.ppid}-planted.json`);
  fs.writeFileSync(file, JSON.stringify({ pid: process.ppid, start: startTime(process.ppid), keys: ['path:/dev/sdb'] }), { mode: 0o644 });
  assert.equal(otherAtWork(DISK, { dir }).atWork, true);
  fs.chownSync(file, 1000, 1000);
  assert.equal(otherAtWork(DISK, { dir }).atWork, false);
  fs.chownSync(file, 0, 0);
  fs.chownSync(dir, 1000, 1000);
  assert.equal(otherAtWork(DISK, { dir }).atWork, false);
});

test('a killed process counts as long as one of its threads still lives', () => {
  const stat = (state, start) => `7 (flash eraser) ${state} ${Array(18).fill('0').join(' ')} ${start} 0`;
  const fail = (code) => { throw Object.assign(new Error(code), { code }); };
  const proc = (files, tasks) => startTime(7, (p) => files[p] ?? fail('ENOENT'), () => (typeof tasks === 'string' ? fail(tasks) : tasks));
  const files = { '/proc/7/stat': stat('Z', '900'), '/proc/7/task/7/stat': stat('Z', '900'), '/proc/7/task/8/stat': stat('D', '901') };
  assert.equal(proc(files, ['7', '8']), '900', 'a thread waits on the drive');
  assert.equal(proc(files, ['7', '9']), null, 'the other thread has gone');
  assert.equal(proc({ ...files, '/proc/7/task/8/stat': stat('X', '901') }, ['7', '8']), null);
  assert.equal(proc(files, 'EACCES'), '900', 'threads that cannot be listed are taken to live');
  assert.equal(proc(files, 'ENOENT'), null);
});

test('a serial number or ID that another listed disk carries does not tie a disk to its mark', (t) => {
  const dir = folder(t);
  const a = { path: '/dev/sdb', serial: '000000000001', reportedUniqueId: '5000000000000001' };
  const b = { ...a, path: '/dev/sdc' };
  holdAtWork(a, as(dir, 10));
  assert.equal(otherAtWork(b, { ...as(dir, 20), listed: [a, b] }).atWork, false, 'two enclosures that say the same');
  assert.equal(otherAtWork(a, { ...as(dir, 20), listed: [a, b] }).atWork, true);
  assert.equal(otherAtWork(b, { ...as(dir, 20), listed: [b] }).atWork, true, 'no other disk carries it');
  assert.equal(atWorkRefusal(b, { ...as(dir, 20), listed: [a, b] }), null);
});

test('every namespace of an NVMe controller is at work with any one of them', (t) => {
  const dir = folder(t);
  const n1 = { path: '/dev/nvme0n1', serial: 'S9' }, n2 = { path: '/dev/nvme0n2', serial: 'S9' }, far = { path: '/dev/nvme10n1', serial: 'S9' };
  holdAtWork(n1, as(dir, 10));
  const listed = [n1, n2, far];
  assert.equal(otherAtWork(n2, { ...as(dir, 20), listed }).atWork, true);
  assert.equal(otherAtWork({ path: '/dev/nvme0' }, as(dir, 20)).atWork, true);
  assert.equal(otherAtWork(far, { ...as(dir, 20), listed }).atWork, false);
});

test('a link or a partition that was typed leads to the whole disk', async () => {
  const realpath = (p) => (p === '/dev/disk/by-id/usb-x-part1' ? '/dev/sdb1' : p);
  assert.equal(linkedPath('/dev/disk/by-id/usb-x-part1', { realpath }), '/dev/sdb1');
  assert.equal(linkedPath('/dev/sdq', { realpath: () => { throw new Error('none'); } }), '/dev/sdq');
  for (const [typed, whole] of [['/dev/sdb1', '/dev/sdb'], ['/dev/sdab12', '/dev/sdab'], ['/dev/nvme0n1p3', '/dev/nvme0n1'], ['/dev/mmcblk0p2', '/dev/mmcblk0'], ['/dev/vda2', '/dev/vda'], ['/dev/nvme0n1', '/dev/nvme0n1'], ['/dev/nvme0', '/dev/nvme0']]) assert.equal(wholeDisk(typed), whole, typed);
  const check = (d) => (d.path === '/dev/sdb' ? AT_WORK_TEXT : null);
  await assert.rejects(refuseAtWork({ path: '/dev/disk/by-id/usb-x-part1' }, { check, realpath }), /at work on this disk/);
});

test('scan-linux looks for the mark on the whole disk of what was typed, and scans what was typed', async () => {
  const { main } = await import('../../tools/scan-linux.mjs');
  const check = (d) => (d.path === '/dev/sdb' ? AT_WORK_TEXT : null);
  let scanned = 0;
  const scan = async () => { scanned++; return {}; };
  const realpath = (p) => (p === '/dev/disk/by-id/usb-x' ? '/dev/sdb' : p);
  for (const dev of ['/dev/sdb1', '/dev/disk/by-id/usb-x']) await assert.rejects(main(['--dev', dev], { platform: 'linux', out: () => {}, scan, atWork: check, find: async () => [{ path: '/dev/sdb' }], realpath }), /at work on this disk/, dev);
  assert.equal(scanned, 0);
});

test('a hold that fails as busy is tried once more, since another window may be trying the disk', async () => {
  const { holdExclusive } = await import('../../src/erase/erase-exec.js');
  const busy = () => Object.assign(new Error('busy'), { code: 'EBUSY' });
  let opens = 0;
  const once = await holdExclusive(['/dev/sdq'], { openFile: async () => { if (!opens++) throw busy(); return { close: async () => {} }; } });
  assert.equal(once.ok, true);
  opens = 0;
  const held = await holdExclusive(['/dev/sdq'], { openFile: async () => { opens++; throw busy(); } });
  assert.equal(held.ok, false);
  assert.match(held.reason, /^busy/);
  assert.equal(opens, 2);
});

test('a marked disk that is busy because it is mounted is refused with its mount points, not as another job', () => {
  const open = () => { throw Object.assign(new Error('busy'), { code: 'EBUSY' }); };
  const check = () => AT_WORK_TEXT;
  const mounted = busyForErase({ path: '/dev/sdb', volumes: [{ path: '/dev/sdb1', mountpoints: ['/mnt/photos', '/srv/a'] }] }, { check, open });
  assert.match(mounted, /mounted at \/mnt\/photos, \/srv\/a/);
  assert.doesNotMatch(mounted, /Another Flash Eraser job/);
  assert.equal(busyForErase({ path: '/dev/sdb', volumes: [{ path: '/dev/sdb1', mountpoints: [] }] }, { check, open }), AT_WORK_TEXT);
});
