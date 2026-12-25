import { readFile, stat } from 'node:fs/promises';

export function linuxDeviceNumber(value) {
  if (typeof value !== 'bigint' || value < 0n) return null;
  const major = ((value & 0x00000000000fff00n) >> 8n) | ((value & 0xfffff00000000000n) >> 32n);
  const minor = (value & 0x00000000000000ffn) | ((value & 0x00000ffffff00000n) >> 12n);
  return `${major}:${minor}`;
}

// Only positive evidence is usable. Swap files on layered filesystems and
// inaccessible paths cannot reliably be mapped to a physical disk here.
export async function observeLinuxSwap({ readText = readFile, statPath = stat } = {}) {
  try {
    const text = await readText('/proc/swaps', 'utf8');
    if (typeof text !== 'string' || text.length > 1024 * 1024) return { state:'unknown', deviceNumbers:[] };
    const lines = text.trim().split(/\r?\n/);
    if (!/^Filename\s+Type\s+Size\s+Used\s+Priority\s*$/.test(lines[0] || '')) return { state:'unknown', deviceNumbers:[] };
    const deviceNumbers = new Set(); let incomplete = false;
    for (const line of lines.slice(1)) {
      const parts = line.trim().split(/\s+/); if (parts.length !== 5) { incomplete = true; continue; }
      const filename = parts[0].replace(/\\([0-7]{3})/g, (_, n) => String.fromCharCode(parseInt(n,8)));
      if (!filename.startsWith('/') || filename.includes('\0')) { incomplete = true; continue; }
      try {
        const info = await statPath(filename, { bigint:true });
        const number = info.isBlockDevice() ? linuxDeviceNumber(info.rdev) : info.isFile() ? linuxDeviceNumber(info.dev) : null;
        if (number) deviceNumbers.add(number); else incomplete = true;
      } catch { incomplete = true; }
    }
    return { state:incomplete ? 'partial' : 'observed', deviceNumbers:[...deviceNumbers] };
  } catch { return { state:'unknown', deviceNumbers:[] }; }
}
