import { readdir } from 'node:fs/promises';

// Read-only sysfs observations, not proof that the device is unused. Directory
// absence, permission errors and missing kernel support are all unknown.
export async function readLinuxBlockLinks(deviceNumber, readDirectory = readdir) {
  if (typeof deviceNumber !== 'string' || !/^\d{1,6}:\d{1,10}$/.test(deviceNumber) || typeof readDirectory !== 'function') throw new TypeError('Invalid block device number');
  const base = `/sys/dev/block/${deviceNumber}`;
  async function list(kind) {
    try {
      const names = await readDirectory(`${base}/${kind}`);
      if (!Array.isArray(names) || !names.every(x => typeof x === 'string' && x && x !== '.' && x !== '..' && !x.includes('/') && !x.includes('\\'))) return null;
      return [...names].sort();
    } catch { return null; }
  }
  const [holders, slaves] = await Promise.all([list('holders'), list('slaves')]);
  return { source: 'Linux sysfs', deviceNumber, holders, slaves, complete: false,
    notice: 'Partial OS topology only; missing links or an empty list do not establish exclusive use.' };
}
