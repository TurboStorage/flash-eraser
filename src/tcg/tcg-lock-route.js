// The drive route for Opal lock, unlock and status (POST /api/drive/tcg-lock). server.js runs its own
// gates first: --allow-erase (a runner exists), the session key, the disk lease, and the identity re-read.
// This handler runs the checks that belong to the lock itself and returns { status, body }; it never
// throws. Only StartSession, Get and Set reach the drive, through tcg-lock.js.
//
// Order: action, password (taken out of the body at once; status may go without it), hash choice, ranges,
// Identify (serial, for the sedutil hash), controller (Linux), holders (lock and unlock: OS disk and
// in-use refusals), Level 0 Discovery and ComID, then the flow. Every refusal before the flow sends nothing.
// Linux: a range can cover every namespace of the controller, so the refusals look at all of them, and a lock holds an
// exclusive open on each while it runs. Before anything is sent (for a lock, inside the hold) the disks are listed again
// (serial, size, system use), and the holders and the drive's serial are read again.
//
// Transport: Linux uses linuxTcgTransport (nvme-cli security send/recv; the hash goes on stdin, or for nvme-cli 1.x
// through a file in memory). Windows uses windowsLockTransport
// (win-lock.js): the password hash goes only over the helper's stdin, never on a command line.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { queryTcg } from './tcg.js';
import { baseComId } from './tcg-erase.js';
import { linuxTcgTransport } from '../linux/linux-tcg.js';
import { nvmeRunner, holdExclusive } from '../erase/erase-exec.js';
import { windowsLockTransport } from '../windows/win-lock.js';
import { lockingState, setLockState, lockRouteRefusal, holdersForLock } from './tcg-lock.js';
import { experimentalNotice } from '../erase/experimental.js';
import { linuxInUse } from '../erase/target-prep.js';
import { listedChange } from '../linux/linux-recheck.js';

const defaultExecute = promisify(execFile);
const HASHES = ['sedutil', 'none'];

function windowsDisk(device) {
  const m = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device?.path || '');
  return m ? Number(m[1]) : null;
}

// Opens the transport for one flow. Tests inject openTransport; the default picks the platform's transport.
export async function defaultOpenTransport({ platform, device, controller, execute, action }) {
  if (platform === 'win32') {
    const disk = windowsDisk(device);
    if (disk == null) throw new Error('Windows disk number not reported');
    return windowsLockTransport(disk, { serial: device.serial || device.reportedUniqueId, expected: { model: device.model, size: device.size }, lock: action === 'lock' });
  }
  // The password hash is in the payload: nvmeRunner gives it to nvme-cli on stdin.
  return linuxTcgTransport(controller, nvmeRunner(execute === defaultExecute ? {} : { execute }));
}

export async function handleTcgLock({
  body, device, platform, identifyController = null, resolveController, holdersOf,
  execute = defaultExecute, openTransport = defaultOpenTransport, readDiscovery = null,
  listed = [], relist = null, reidentify = null, openFile,
}) {
  // The password leaves the request object before any check can return: nothing later reads it from there.
  const password = typeof body?.password === 'string' ? body.password : '';
  if (body && typeof body === 'object') delete body.password;
  const act = String(body?.action ?? '');
  if (!['status', 'lock', 'unlock'].includes(act)) return { status: 400, body: { error: 'Action: status, lock or unlock.' } };
  // Status may go without a password (Level 0 Discovery only); lock and unlock always need one.
  if (password.length > 32 || (act !== 'status' && password.length < 1)) return { status: 400, body: { action: act, error: 'Password: 1 to 32 characters.' } };
  const hash = body.hash === undefined ? 'sedutil' : String(body.hash);
  if (!HASHES.includes(hash)) return { status: 400, body: { action: act, error: 'Hash: sedutil or none.' } };
  const authority = body.authority === 'User1' ? 'User1' : 'Admin1';
  const ranges = body.ranges ?? [0];
  if (!Array.isArray(ranges) || ranges.length < 1 || ranges.length > 16 || !ranges.every((r) => Number.isInteger(r) && r >= 0 && r <= 255)) {
    return { status: 400, body: { action: act, error: 'Ranges: 1 to 16 integers, each 0 to 255.' } };
  }
  if (password && hash === 'sedutil' && (!identifyController?.serial)) {
    return { status: 409, body: { action: act, error: 'Identify Controller not read: the serial is the sedutil hash salt.' } };
  }
  if (platform === 'win32' && (act !== 'status' || password) && (device.system !== false || device.boot !== false)) {
    return { status: 409, body: { action: act, error: device.system === true || device.boot === true ? 'This is the system or boot disk: refused.' : 'Windows does not say whether this is the system or boot disk: refused.' } };
  }
  const controller = platform === 'win32' ? null : await resolveController(device.path);
  if (platform !== 'win32' && !controller) return { status: 400, body: { action: act, error: 'NVMe controller not resolved for this drive.' } };
  // Every namespace of this controller in the inventory; the chosen one alone on Windows.
  const spaces = [device];
  if (platform !== 'win32' && act !== 'status') {
    try {
      for (const d of listed) if (d.path !== device.path && /^\/dev\/nvme\d+n\d+$/.test(d.path) && await resolveController(d.path) === controller) spaces.push(d);
    } catch (e) { return { status: 409, body: { action: act, error: `The namespaces of this controller could not be listed: ${e.message}` } }; }
  }
  const refusal = async () => {
    for (const space of spaces) {
      const holders = await Promise.resolve().then(() => holdersOf(space.path)).catch((e) => ({ ok: false, error: e.message }));
      let why = lockRouteRefusal({ action: act, holders: holdersForLock(platform, holders, space) });
      // Also pool or array membership, and a source about the system that could not be read.
      if (!why && act === 'lock' && platform !== 'win32') why = linuxInUse(space).blockers.join(' ') || null;
      if (why) return [spaces.length > 1 ? `${space.path}: ${why}` : why, ...(space.systemUse?.system ?? [])].join(' ');
    }
    return null;
  };
  // The disks listed again: serial, size and system use of every namespace held.
  const changed = async () => {
    let fresh; try { fresh = await relist(); } catch (e) { return `the disks could not be listed again (${e.message}); nothing was sent`; }
    for (const space of spaces) { const why = listedChange(space, fresh, { inUse: act === 'lock' }); if (why) return `${why}; nothing was sent`; }
    return null;
  };
  if (act !== 'status') {
    const why = await refusal();
    if (why) return { status: 409, body: { action: act, error: why } };
  }
  let hold = null;
  if (act === 'lock' && platform !== 'win32') {
    hold = await holdExclusive(spaces.map((d) => d.path), openFile ? { openFile } : {});
    if (!hold.ok) return { status: 409, body: { action: act, error: `lock refused: exclusive open of ${hold.path} failed: ${hold.reason}` } };
  }
  try {
    if (act !== 'status' && platform !== 'win32') {
      const now = await Promise.resolve().then(reidentify).catch(() => null);
      const why = !now?.serial || String(now.serial).trim() !== String(identifyController?.serial ?? '').trim() ? 'the drive did not answer with the same serial; nothing was sent' : await changed() ?? await refusal();
      if (why) return { status: 409, body: { action: act, error: why } };
    }
    return await flowResult();
  } finally { await hold?.release(); }

  async function flowResult() {
    const q = readDiscovery ? await readDiscovery({ device, platform, identifyController, controller, execute })
      : await queryTcg(device, { platform, identifyController, controller, execute });
    const discovery = q.discovery ?? q;
    const comId = baseComId(discovery);
    if (comId == null) return { status: 409, body: { action: act, error: 'Level 0 Discovery did not give a base ComID: locking state unknown.' } };
    if (act === 'status' && !password) return { status: 200, body: { action: act, ok: true, experimental: experimentalNotice('nvme'), discovery: discovery.locking ?? null } };
    let transport = null;
    try {
      transport = await openTransport({ platform, device, controller, execute, action: act });
      const flow = { transport, comId, authority, password, serial: identifyController?.serial ?? null, hash, ranges };
      const r = act === 'status' ? await lockingState(flow) : await setLockState({ ...flow, action: act, discovery });
      return { status: 200, body: { action: act, experimental: experimentalNotice('nvme'), ...r } };
    } catch (e) {
      return { status: 200, body: { action: act, ok: false, experimental: experimentalNotice('nvme'), error: e.message, code: e.code ?? 'error' } };
    } finally {
      await Promise.resolve(transport?.close?.()).catch(() => {});
    }
  }
}
