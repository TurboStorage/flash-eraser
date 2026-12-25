// The drive read again right before a command that changes it, inside the exclusive hold where there is one: Identify
// Controller and Namespace, the controller behind the path, and a fresh listing. Anything that differs or cannot be
// read refuses. Reads only; it opens no namespace with O_EXCL, so it runs while the caller holds them. With pin
// (linux-pin.js, opened before this is called) each namespace's open handle must also be the listed device.
import { decodeIdentifyController, decodeIdentifyNamespace } from '../drives/nvme-decode.js';
import { resolveLinuxController } from '../drives/nvme-query.js';
import { linuxInUse } from '../erase/target-prep.js';
import { parseNamespaceList } from '../erase/erase-exec.js';

const norm = (s) => String(s ?? '').replace(/[\s._-]/g, '').toUpperCase();
const trim = (s) => String(s ?? '').trim();
const firstLine = (e) => String(e?.stderr || e?.message || e).trim().split('\n')[0];

// Why the listed disk is no longer the one that was checked, or may not be changed. Null when nothing differs.
// inUse false (Opal unlock): mounts and holders do not count, only that it is the same disk and not the system's.
export function listedChange(was, devices, { inUse = true } = {}) {
  const hits = devices.filter((d) => d.path === was.path);
  if (hits.length !== 1) return `${was.path} is no longer listed`;
  const now = hits[0];
  if (!norm(now.serial) || norm(now.serial) !== norm(was.serial)) return `${was.path} now reports serial ${trim(now.serial) || 'none'}, not ${trim(was.serial) || 'none'}`;
  if (!(now.size > 0) || now.size !== was.size) return `${was.path} now reports size ${now.size ?? 'unknown'}, not ${was.size ?? 'unknown'}`;
  if (was.kernelDeviceNumber && now.kernelDeviceNumber !== was.kernelDeviceNumber) return `${was.path} is now kernel device ${now.kernelDeviceNumber ?? 'unknown'}, not ${was.kernelDeviceNumber}`;
  if (now.system === true || now.boot === true) return [`${was.path} is the system or boot disk`, ...(now.systemUse?.system ?? [])].join(': ');
  if (now.swap === true) return `swap is active on ${was.path}`;
  if (!inUse) return null;
  const unread = [now, ...(now.volumes ?? [])].filter((n) => !Array.isArray(n.topology?.holders));
  if (unread.length) return `the holder list of ${unread.map((n) => n.path).join(', ')} could not be read`;
  const use = linuxInUse(now).blockers;
  return use.length ? `${was.path}: ${use.join(' ')}` : null;
}

// state: what erase-exec.js inspect returned. Returns the refusal text, or null.
export async function nvmeChange(state, nvme, { discoverDevices, link, pin = null } = {}) {
  const refused = (why) => `the drive was read again right before the command: ${why}; the command was not sent`;
  try {
    const id = decodeIdentifyController(await nvme(['id-ctrl', state.controller, '-b']));
    if (!trim(id.serial) || trim(id.serial) !== trim(state.id.serial) || trim(id.model) !== trim(state.id.model)) return refused(`Identify Controller now reports ${trim(id.model) || 'no model'}, serial ${trim(id.serial) || 'none'}`);
    const ns = decodeIdentifyNamespace(await nvme(['id-ns', state.device.path, '-b']));
    if (String(ns.sizeBlocks ?? ns.nsze) !== String(state.ns.sizeBlocks ?? state.ns.nsze)) return refused('Identify Namespace now reports another size');
    if (await resolveLinuxController(state.device.path, link ? { link } : {}) !== state.controller) return refused(`${state.device.path} is now behind another controller`);
    // A namespace that was not there at the inspection is neither held nor checked.
    const seen = (list) => [...(list ?? [])].sort((a, b) => a - b).join(', ');
    for (const [was, args] of [[state.activeNamespaces, []], [state.allocatedNamespaces, ['--all']]]) {
      if (!was && args.length) continue;
      const now = seen(parseNamespaceList(await nvme(['list-ns', state.controller, ...args])));
      if (!was || now !== seen(was)) return refused(`the controller now lists namespace(s) ${now || 'none'}, not ${seen(was) || 'none'}`);
    }
    const devices = await discoverDevices();
    for (const was of [state.device, ...(state.peers ?? []).filter((p) => p.path !== state.device.path)]) {
      const why = listedChange(was, devices) ?? await pin?.differs(was.path, devices.find((d) => d.path === was.path).kernelDeviceNumber);
      if (why) return refused(why);
    }
    return null;
  } catch (e) { return refused(`it could not be read (${firstLine(e)})`); }
}
