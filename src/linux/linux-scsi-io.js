// The Linux layer of the SAS erase: SG_IO through linux-sgio.js on a held device, and what the system knows about
// the disk. It makes no erase decision. Every command is one of the definitions in scsi-commands.js, checked again
// right before the ioctl. An erase or a recovery holds the disk, and every other path to it, open with O_EXCL for the
// whole job.
//
// Facts come from lsblk and sysfs: the VPD pages the kernel keeps (/sys/block/<disk>/device/vpd_pg80, vpd_pg83), so
// that no command is sent to any other disk; holders for device-mapper, md and multipath; H:C:T:L for other logical
// units of the same target.
import { execFile } from 'node:child_process';
import { closeSync, constants, openSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { holdFolder, rootOnlyFile, plainFile } from './linux-held-folder.js';
import { jobPlace, notCheckedText } from './linux-job-place.js';
import { SgIoError, runSgIoInWorker, sgIo } from './linux-sgio.js';
import { linuxInUse } from '../erase/target-prep.js';
import { LSBLK_COLUMNS, SYSTEM_MOUNT_POINTS, readSystemFacts, systemUse } from './linux-system-use.js';
import { openedAgain } from '../erase/erase-exec.js';
import { discover } from '../drives/devices.js';
import { keepAwake } from './linux-ata-awake.js';
import { definedCommand, decodeVpdDeviceId, decodeVpdSerial } from '../scsi/scsi-commands.js';
import { RECORD_DIR, fileRecords, revisionOf } from '../scsi/scsi-records.js';
import { runScsiJob } from '../scsi/scsi-job.js';
import { chooseCheck, chooseMark, noMark } from './linux-at-work.js';
import { openAlone, otherUsers } from './linux-other-users.js';

const DISK = /^\/dev\/sd[a-z]+$/;
const SENSE_LENGTH = 252;
const SYSTEM_MOUNTS = new Set([...SYSTEM_MOUNT_POINTS, '[SWAP]']);
// errno values with which the kernel rejects SG_IO before it queues the command.
const NEVER_SENT = new Set([1 /* EPERM */, 13 /* EACCES */, 14 /* EFAULT */, 22 /* EINVAL */, 25 /* ENOTTY */]);
const GONE = new Set([6 /* ENXIO */, 19 /* ENODEV */]);
const DID_NO_CONNECT = 0x01, DRIVER_SENSE = 0x08;

const norm = (s) => String(s ?? '').replace(/[\s._-]/g, '').toUpperCase();
const run = promisify(execFile);

export { rootOnlyFile };

// Holds off sleep and shutdown while a job runs; the hold ends with this process, however it ends. Returns release().
function holdAwake(notes) {
  const held = keepAwake().then((k) => { if (k.warning) notes.push(k.warning); return k; });
  return () => { held.then((k) => k.release()); };
}

// The records of this run's place, with those left in other places by an earlier run. Saves go to this run's place, and
// a record saved there is removed from the other places, so no older copy of it or of its saved blocks stays behind.
// Where this run's place is gone after a restart (move false), the older copies stay, and only
// lose their original blocks once the record no longer holds them.
function withEarlier(main, others, notes, move) {
  const record = async (request) => {
    const out = await main(request);
    // A record that no longer holds original blocks must not leave them in an older copy.
    if (request.op === 'save' && (move || !request.record.originals)) {
      for (const other of others) {
        try {
          const from = await other({ op: 'remove', record: request.record, scrub: !move });
          if (from && move) notes.push(`The job record ${from} was moved to this run's folder.`);
        } catch (e) {
          // A place that is refused or cannot be written does not stop the job.
          if (!notes.includes(e.message)) notes.push(e.message);
        }
      }
    }
    if (request.op !== 'list') return out;
    // The records taken from a place that keeps no owners: anyone can have written them.
    const unchecked = new Set();
    for (const other of others) {
      let more = [];
      try { more = await other(request); } catch (e) {
        if (e.code !== 'EFOLDER') throw e;
        notes.push(e.message);
      }
      // The later copy of a job, whichever place holds it; an unchecked one never goes before a checked one.
      for (const r of more) {
        if (other.unchecked) unchecked.add(r);
        const at = out.findIndex((x) => x.jobId === r.jobId);
        if (at < 0) out.push(r);
        else if (unchecked.has(out[at]) === unchecked.has(r) ? revisionOf(r) > revisionOf(out[at]) : unchecked.has(out[at])) out[at] = r;
      }
    }
    // Unchecked records go first, so that a planted one is never taken as the latest job while a checked one exists.
    return out.sort((a, b) => unchecked.has(b) - unchecked.has(a) || String(a.createdAt).localeCompare(String(b.createdAt)));
  };
  record.close = () => { for (const r of [main, ...others]) r.close(); };
  return record;
}

export function linuxSystem({
  ioctl = null, exec = run, open = openSync, openIn = open === openSync ? otherUsers : () => [], close = closeSync, read = readFileSync, readdir = readdirSync, realpath = realpathSync,
  recordDir = RECORD_DIR, records = null, folderOptions = {}, onNotice = null,
  // Where the job records go; a recordDir of its own is used as given.
  place = recordDir === RECORD_DIR ? () => jobPlace() : null, awake = holdAwake, wait = null, now = null,
  mark = chooseMark('sas', { exec: exec === run ? null : exec }),
  // Called before each command of a session that only reads; throws when nothing more may be sent.
  look = null,
  // What names the system's own partitions beyond the mounts (linux-system-use.js).
  systemFacts = readSystemFacts,
} = {}) {
  async function disks() {
    const { stdout } = await exec('lsblk', ['-J', '-b', '-o', `NAME,${LSBLK_COLUMNS}`]);
    const listed = JSON.parse(stdout), use = await systemUse(listed, await systemFacts());
    return (listed.blockdevices ?? []).filter((d) => d.type === 'disk').map((d) => ({ ...d, use: use.get(d.path) }));
  }
  const descendants = (node) => (node.children ?? []).flatMap((c) => [c, ...descendants(c)]);
  const mounts = (n) => (n.mountpoints ?? []).filter(Boolean);
  const holders = (name) => { try { return readdir(`/sys/class/block/${name}/holders`); } catch { return null; } };

  // Why a disk must not be written: mounts, swap, stacked devices and holders of it or of its partitions.
  function uses(node) {
    // A file system or swap directly on the disk, without a partition, counts like one on a partition.
    const volumes = [...(node.fstype || mounts(node).length ? [node] : []), ...descendants(node)].map((c) => ({ path: c.path, type: c.type, filesystem: c.fstype, mountpoints: mounts(c), topology: { holders: holders(c.name) } }));
    const own = holders(node.name);
    const device = { path: node.path, topology: { holders: own }, volumes };
    const out = [...linuxInUse(device).blockers, ...(node.use?.system ?? []), ...(node.use?.doubts ?? [])];
    for (const map of volumes.filter((v) => v.type === 'mpath')) out.push(`A multipath map is assembled on this disk. Release it first: multipath -f ${path.basename(map.path)}`);
    for (const v of [device, ...volumes.filter((x) => x.path !== node.path)]) if (!v.topology.holders) out.push(`The holder list of ${v.path} cannot be read, so use by LVM, LUKS or md cannot be ruled out.`);
    return out;
  }
  const isSystem = (node) => Boolean(node.use?.system.length) || [node, ...descendants(node)].some((n) => mounts(n).some((m) => SYSTEM_MOUNTS.has(m)));

  // The VPD identity of a disk as the kernel holds it.
  function ids(name) {
    const page = (file, decode) => { try { return decode(read(`/sys/block/${name}/device/${file}`)); } catch { return null; } };
    return { serial: page('vpd_pg80', decodeVpdSerial), designator: page('vpd_pg83', decodeVpdDeviceId) };
  }
  const address = (name) => {
    try { const m = /^(\d+:\d+:\d+):(\d+)$/.exec(path.basename(realpath(`/sys/block/${name}/device`))); return m ? { target: m[1], unit: m[2] } : null; }
    catch { return null; }
  };

  function facts(all, devicePath) {
    const me = all.find((d) => d.path === devicePath);
    if (!me) return { system: null, inUse: ['the disk is no longer listed by the system'], paths: [], otherUnits: [], unitsKnown: false, duplicates: [] };
    const mine = ids(me.name), at = address(me.name);
    const serial = norm(mine.serial ?? me.serial);
    const out = { system: isSystem(me), inUse: uses(me), paths: [], otherUnits: [], unitsKnown: at !== null, duplicates: [] };
    if (me.use?.system.length) out.systemWhy = me.use.system;
    const others = all.filter((d) => d !== me).map((d) => ({ d, ...ids(d.name), at: address(d.name) }));
    // Only SCSI disks have a target and logical unit to compare.
    if (others.some((o) => /^sd[a-z]+$/.test(o.d.name) && !o.at)) out.unitsKnown = false;
    const paths = others.filter((o) => mine.designator && o.designator === mine.designator);
    for (const o of paths) {
      out.paths.push({ name: o.d.path, designator: o.designator, inUse: uses(o.d) });
      if (isSystem(o.d)) out.system = true;
    }
    // Other logical units: the same target, by any path to this unit, under another unit number; and every path to those.
    const seenAt = [at, ...paths.map((o) => o.at)].filter(Boolean);
    const units = others.filter((o) => !paths.includes(o) && o.at && seenAt.some((a) => a.target === o.at.target && a.unit !== o.at.unit));
    units.push(...others.filter((o) => !paths.includes(o) && !units.includes(o) && o.designator && units.some((u) => u.designator === o.designator)));
    for (const o of units) out.otherUnits.push({ name: o.d.path, id: o.designator, inUse: [...uses(o.d), ...(isSystem(o.d) ? ['it is the system or boot disk'] : [])] });
    for (const o of others) {
      if (paths.includes(o) || units.includes(o) || !serial || norm(o.serial ?? o.d.serial) !== serial) continue;
      // Its own designator and no address to compare: perhaps another unit of this drive, which is not known.
      if (mine.designator && o.designator && (!at || !o.at)) out.unitsKnown = false;
      else out.duplicates.push(o.d.path);
    }
    return out;
  }

  // What the system lists for the disk and for every disk the job can reach through it.
  async function marked(devicePath) {
    const names = (d) => ({ path: d.path, serial: d.serial, reportedUniqueId: d.wwn, designator: ids(d.name).designator });
    let reached = [{ path: devicePath }];
    try {
      const all = await disks(), me = all.find((d) => d.path === devicePath);
      if (me) {
        const { paths, otherUnits } = facts(all, devicePath);
        const near = new Set([...paths, ...otherUnits].map((p) => p.name));
        reached = [names(me), ...all.filter((d) => near.has(d.path)).map(names)];
      }
    } catch { /* the path alone is marked */ }
    return mark(reached);
  }

  async function openSession(devicePath, { change }) {
    if (!DISK.test(devicePath)) throw new Error(`${devicePath} is not a SCSI disk path (/dev/sdX)`);
    const flags = change ? constants.O_RDWR | (constants.O_EXCL ?? 0) : constants.O_RDONLY;
    const hold = async (p) => {
      const openIt = async () => open(p, flags | (constants.O_NONBLOCK ?? 0));
      try { return await openedAgain(() => (change ? openAlone(p, openIt, openIn) : openIt())); }
      catch (e) {
        if (e.code === 'EBUSY') {
          const node = (await disks()).find((d) => d.path === p);
          throw new Error(`${p} is in use: ${e.by ? `it is open in ${e.by}` : (node && uses(node).join(' ')) || 'the kernel reports it busy (mounted, held or opened exclusively elsewhere)'}`);
        }
        if (e.code === 'EACCES' || e.code === 'EPERM') throw new Error(`${p} cannot be opened: run as root`);
        throw new Error(`${p} cannot be opened: ${e.code ?? e.message}`);
      }
    };
    const fd = await hold(devicePath);
    const others = [];
    let goneWhy = null;
    const notes = [];
    const release = change ? awake(notes) : null;
    // A session that may change the drive marks it, its other paths and the other logical units, while it is open.
    const atWork = change ? await marked(devicePath) : noMark();
    if (atWork.warning) notes.push(atWork.warning);
    // Whatever stops the opening, the disk is closed and the mark released.
    try {
      const releaseOthers = () => { for (const h of others.splice(0)) { try { close(h); } catch { /* the disk may be gone */ } } };

      async function send(command) {
        // Checked here, with nothing between this and the ioctl but the call itself.
        if (!definedCommand(command)) throw new Error('not a defined SCSI command; nothing was sent');
        if (!change) look?.();
        const call = { fd, cdb: command.cdb, direction: command.direction, dataLength: command.dataLength, dataOut: command.dataOut, timeoutMs: command.timeoutSeconds * 1000, senseLength: SENSE_LENGTH };
        let r;
        try { r = ioctl ? sgIo({ ...call, ioctl }) : await runSgIoInWorker(call); }
        catch (e) {
          const errno = e?.errno ?? null;
          if (GONE.has(errno)) goneWhy = `the kernel reports no such device, errno ${errno}`;
          // Anything but a failed ioctl was raised before the call was made.
          const issued = e instanceof SgIoError && !NEVER_SENT.has(errno);
          return { issued, ok: false, status: null, sense: null, data: null, os: { errno, system: String(e?.message ?? e) } };
        }
        const driver = r.driverStatus & 0x0f;
        const answered = r.hostStatus === 0 && (driver === 0 || driver === DRIVER_SENSE);
        if (r.hostStatus === DID_NO_CONNECT) goneWhy = 'the controller reports no connection to the drive';
        return {
          issued: true, ok: answered, status: answered ? r.status : null,
          sense: answered && r.senseBytes.length ? r.senseBytes : null,
          data: answered && command.direction === 'from-dev' ? r.data : null,
          os: { hostStatus: r.hostStatus, driverStatus: r.driverStatus },
        };
      }

      let record = records;
      if (!record) {
        const where = place?.();
        const inBase = (base) => path.join(base, 'sas-secure');
        const at = (dir, { top, keeps = true }) => fileRecords({
          dir, notes,
          hold: ({ create }) => holdFolder(dir, { ...(top ? { top } : {}), ...folderOptions, create: create && keeps, rootOnly: keeps }),
          trust: keeps ? (stats) => rootOnlyFile(stats) : (stats) => { plainFile(stats); if (!notes.includes(notCheckedText(dir))) notes.push(notCheckedText(dir)); },
        });
        record = where ? at(inBase(where.base), { top: where.top }) : at(recordDir, {});
        if (where?.notice) { notes.push(where.notice); onNotice?.(where.notice, inBase(where.base)); }
        if (where?.others.length) record = withEarlier(record, where.others.map((o) => Object.assign(at(inBase(o.base), o), { unchecked: o.keeps === false })), notes, !where.lost);
      }
      const session = {
        notes,
        send,
        gone: () => goneWhy,
        async readNow() {
          const me = (await disks()).find((d) => d.path === devicePath);
          if (!me) return { model: null, serial: null, uniqueId: null, size: null, path: null };
          const text = (v) => String(v ?? '').trim() || null;
          return { model: text(me.model), serial: text(me.serial), uniqueId: text(me.wwn), size: Number(me.size) || 0, path: me.path };
        },
        async host() { return facts(await disks(), devicePath); },
        async takeOffline({ units = false } = {}) {
          if (!change) throw new Error('the disk was opened for reading only');
          if (others.length) return;
          const { paths, otherUnits } = facts(await disks(), devicePath);
          try { for (const p of [...paths, ...(units ? otherUnits : [])]) others.push(await hold(p.name)); }
          catch (e) { releaseOthers(); throw e; }
        },
        async bringOnline() { releaseOthers(); },
        record,
        async close() {
          releaseOthers();
          try { record.close?.(); }
          finally { try { close(fd); } finally { atWork.release(); release?.(); } }
        },
      };
      if (wait) session.wait = wait;
      if (now) session.now = now;
      return session;
    } catch (e) {
      for (const h of [...others, fd]) { try { close(h); } catch { /* the disk may be gone */ } }
      atWork.release();
      release?.();
      throw e;
    }
  }

  return { platform: 'linux', open: openSession };
}

// One action on a SAS drive: { action: 'inspect' | 'erase' | 'settle', expected (erase-confirm.js),
// method, jobId, onLive, shouldStop, deps }.
export async function runScsi({ deps = {}, ...request } = {}) {
  let kept = null;
  const onNotice = (notice, dir) => {
    kept = dir;
    try { request.onLive?.({ stage: 'check', at: new Date().toISOString(), data: { notice } }); } catch { /* the view must not affect the erase */ }
  };
  // A read is left out while another job is at work on the disk.
  if (request.action === 'inspect') {
    const disk = request.expected ?? request.device;
    const check = chooseCheck('sas', deps);
    let busy = check(disk);
    // The list tells whether another disk carries the same serial number or ID.
    const list = deps.discover ?? (deps.exec ? null : discover);
    if (busy && list) { try { busy = check(disk, { listed: await list() }); } catch { /* the first answer stands */ } }
    if (busy) return { ok: false, sent: false, commandState: 'not-sent', identifySerial: null, error: busy, result: busy, steps: [], warnings: [], nextActions: [] };
  }
  const result = await runScsiJob(linuxSystem({ onNotice, ...deps }), request);
  return kept ? { ...result, jobFiles: kept, result: [result.result, `Job records: ${kept}.`].filter(Boolean).join(' ') } : result;
}
