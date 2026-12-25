// A plain read handle on each disk, opened before the last check and kept until the command that changes the disk has
// ended. The kernel does not give the number of an open device to another disk, so a handle whose number is the listed
// one shows that the name still means the disk that was opened. Not exclusive: the command's own exclusive open works.
// Nothing is read or written.
import { open, constants } from 'node:fs/promises';
import { linuxDeviceNumber } from './linux-swap.js';

export async function pinDevices(paths, { openFile = open } = {}) {
  const handles = new Map(), failed = new Map();
  for (const path of new Set(paths)) {
    try { handles.set(path, await openFile(path, constants.O_RDONLY)); }
    catch (e) { failed.set(path, e.code ?? e.message); }
  }
  return {
    // Why the command must not run: the handle's device number against the listed MAJ:MIN. Null when they agree.
    async differs(path, listed, handle = handles.get(path)) {
      if (!handle) return `${path} could not be opened (${failed.get(path) ?? 'not opened'})`;
      let number;
      try { number = linuxDeviceNumber((await handle.stat({ bigint: true })).rdev); }
      catch (e) { return `the device number behind ${path} could not be read (${e.code ?? e.message})`; }
      if (!number || !listed) return `the device number of ${path} could not be read`;
      return number === listed ? null : `the open ${path} is device ${number}, the listed one is ${listed}`;
    },
    async release() { for (const h of handles.values()) await h.close?.().catch(() => {}); handles.clear(); },
  };
}
