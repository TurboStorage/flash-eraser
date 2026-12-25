#!/usr/bin/env node
// Builds the two downloads and their checksum file:
//   flash-eraser-<version>-windows-x64.zip, flash-eraser-<version>-linux-x64.tar.gz, SHA256SUMS.txt
// Each holds the package.json "files" list, Koffi for its own system, the compiled programs from dist/, its own
// copy of Node.js (unpacked from the official nodejs.org archive) and the licence texts.
//   node packaging/package.mjs --node-win <folder> --node-linux <folder> [--licenses <file>] [--out <folder>]
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import { makeZip, releaseEntries } from './release.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// What each package adds to the shared files: [name in the package, source, mode].
export const EXTRAS = Object.freeze({
  windows: (root, node) => [['flash-eraser.exe', path.join(root, 'dist', 'flash-eraser.exe')], ['dist/native-probe.exe', path.join(root, 'dist', 'native-probe.exe')],
    ['node/node.exe', path.join(node, 'node.exe')], ['node/LICENSE', path.join(node, 'LICENSE')]],
  linux: (root, node) => [['dist/native-probe', path.join(root, 'dist', 'native-probe'), 0o755],
    ['node/bin/node', path.join(node, 'bin', 'node'), 0o755], ['node/LICENSE', path.join(node, 'LICENSE')]],
});

// The shared files that belong in one system's package: the other system's Koffi and start script stay out.
export function belongs(name, system) {
  const other = system === 'windows' ? 'linux' : 'win32';
  return !name.includes(`/koffi-${other}-`) && !/\/koffi-(?:linux|win32)-arm64\//.test(name)
    && !name.endsWith(system === 'windows' ? '/start-linux.sh' : '/start-windows.cmd');
}

export function packageEntries(system, { root = ROOT, node, licenses = null } = {}) {
  const { top, entries } = releaseEntries(root);
  const add = EXTRAS[system](root, node), missing = add.filter(([, src]) => !existsSync(src)).map(([, src]) => src);
  if (missing.length) throw new Error(`missing for the ${system} package:\n  ${missing.join('\n  ')}`);
  return { top, entries: [...entries.filter((e) => belongs(e.name, system)),
    ...add.map(([name, src, mode]) => ({ name: `${top}/${name}`, data: readFileSync(src), mode: mode ?? 0o644 })),
    ...(licenses ? [{ name: `${top}/THIRD-PARTY-LICENSES.txt`, data: readFileSync(licenses), mode: 0o644 }] : [])] };
}

// POSIX ustar: one 512-byte header per file, data padded to 512 bytes, two empty blocks at the end.
export function makeTar(entries, date = new Date()) {
  const out = [];
  for (const e of entries) {
    const h = Buffer.alloc(512);
    let name = e.name, prefix = '';
    if (Buffer.byteLength(name) > 100) {
      const cut = name.indexOf('/', name.length - 101);
      if (cut < 1 || cut > 155) throw new Error(`name too long for the archive: ${name}`);
      prefix = name.slice(0, cut); name = name.slice(cut + 1);
    }
    const octal = (n, len) => `${n.toString(8).padStart(len - 1, '0')}\0`;
    h.write(name, 0); h.write(octal(e.mode ?? 0o644, 8), 100); h.write(octal(0, 8), 108); h.write(octal(0, 8), 116);
    h.write(octal(e.data.length, 12), 124); h.write(octal(Math.floor(date.getTime() / 1000), 12), 136);
    h.write('        ', 148); h.write('0', 156); h.write('ustar\0' + '00', 257); h.write(prefix, 345);
    h.write(`${h.reduce((a, b) => a + b, 0).toString(8).padStart(6, '0')}\0 `, 148);
    out.push(h, e.data, Buffer.alloc((512 - (e.data.length % 512)) % 512));
  }
  out.push(Buffer.alloc(1024));
  return Buffer.concat(out);
}

export function buildPackages({ root = ROOT, nodeWin, nodeLinux, licenses = null, out = path.join(root, 'dist', 'packages') }) {
  mkdirSync(out, { recursive: true });
  const made = [];
  const save = (file, data) => { writeFileSync(path.join(out, file), data); made.push({ file, bytes: data.length, sha256: createHash('sha256').update(data).digest('hex') }); };
  if (nodeWin) { const p = packageEntries('windows', { root, node: nodeWin, licenses }); save(`${p.top}-windows-x64.zip`, makeZip(p.entries)); }
  if (nodeLinux) { const p = packageEntries('linux', { root, node: nodeLinux, licenses }); save(`${p.top}-linux-x64.tar.gz`, zlib.gzipSync(makeTar(p.entries), { level: 9 })); }
  writeFileSync(path.join(out, 'SHA256SUMS.txt'), made.map((m) => `${m.sha256}  ${m.file}\n`).join(''));
  return made;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const value = (flag) => { const i = process.argv.indexOf(flag); return i < 0 ? undefined : process.argv[i + 1]; };
  try {
    const made = buildPackages({ nodeWin: value('--node-win'), nodeLinux: value('--node-linux'), licenses: value('--licenses') ?? null, ...(value('--out') ? { out: path.resolve(value('--out')) } : {}) });
    if (!made.length) throw new Error('name at least one of --node-win and --node-linux');
    for (const m of made) console.log(`${m.file}  ${m.bytes} bytes  ${m.sha256}`);
  } catch (e) { console.error(e.message); process.exitCode = 1; }
}
