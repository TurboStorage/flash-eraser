#!/usr/bin/env node
// Release zip. Packs the package.json "files" list (folders
// expanded, *.test.js left out) into dist/flash-eraser-<version>.zip under one top folder, after
// checking that every relative import reachable from server.js and the shipped tools is in the list
// and that every tools/*.mjs the README names is in it too.
// No build dependencies: a small zip writer (deflate from zlib, CRC-32 from zlib.crc32). The zip also
// carries Koffi (run-time dependency, Linux SG_IO only): see KOFFI_RUNTIME_FILES below.
//   node packaging/release.mjs            build the zip
//   node packaging/release.mjs --check    only check the file list, imports and README tools
import { readFileSync, writeFileSync, mkdirSync, statSync, readdirSync, existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// Koffi: the one native dependency, used only for Linux SG_IO. The zip carries the files
// Koffi loads at run time and, for x64 and arm64, the binary for glibc Linux and for Windows.
// Other platforms, musl builds, docs and C++ sources are left out on purpose (release size). A musl
// host finds no binary and reports Koffi as not installed.
export const KOFFI_RUNTIME_FILES = Object.freeze([
  'node_modules/koffi/package.json', 'node_modules/koffi/LICENSE.txt',
  'node_modules/koffi/index.js', 'node_modules/koffi/index.cjs', 'node_modules/koffi/indirect.js', 'node_modules/koffi/indirect.cjs',
  'node_modules/koffi/src/koffi/index.js', 'node_modules/koffi/src/koffi/index.cjs',
  'node_modules/koffi/src/koffi/indirect.js', 'node_modules/koffi/src/koffi/indirect.cjs',
  'node_modules/koffi/src/koffi/src/static.js', 'node_modules/koffi/src/koffi/src/static.cjs',
]);
export const KOFFI_PLATFORM_FILES = Object.freeze(['linux', 'win32'].flatMap((os) => ['x64', 'arm64'].flatMap((arch) => [
  `node_modules/@koromix/koffi-${os}-${arch}/package.json`,
  `node_modules/@koromix/koffi-${os}-${arch}/index.js`,
  `node_modules/@koromix/koffi-${os}-${arch}/${os}_${arch}/koffi.node`,
])));

// Missing Koffi files, named, with the install step that provides them (empty when all are present).
export function koffiProblems(root = ROOT) {
  const hint = 'run npm install, then npm install --no-save --force @koromix/koffi-linux-x64@3.5.0 @koromix/koffi-linux-arm64@3.5.0 @koromix/koffi-win32-x64@3.5.0 @koromix/koffi-win32-arm64@3.5.0';
  return [...KOFFI_RUNTIME_FILES, ...KOFFI_PLATFORM_FILES]
    .filter((f) => !existsSync(path.join(root, f)))
    .map((f) => `${f} (missing; the release carries Koffi: ${hint})`);
}

// package.json "files" with folders expanded, plus the Koffi files; forward slashes, sorted, no tests.
export function releaseFiles(root = ROOT) {
  const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'));
  const out = new Set();
  const walk = (rel) => {
    const abs = path.join(root, rel);
    if (!existsSync(abs)) throw new Error(`package.json files lists ${rel}, which does not exist`);
    if (statSync(abs).isDirectory()) { for (const e of readdirSync(abs)) walk(`${rel}/${e}`); return; }
    if (!/\.test\.(m?js)$/.test(rel)) out.add(rel);
  };
  for (const f of pkg.files) walk(f.replace(/\\/g, '/').replace(/\/$/, ''));
  for (const f of [...KOFFI_RUNTIME_FILES, ...KOFFI_PLATFORM_FILES]) out.add(f);
  return { name: pkg.name, version: pkg.version, files: [...out].sort() };
}

// Relative imports of one JS file: static, and every relative literal inside a dynamic import().
export function relativeImports(source) {
  const re = /(?:^|[^\w.])(?:import|export)\s[^'"]*?from\s*['"](\.{1,2}\/[^'"]+)['"]|^\s*import\s*['"](\.{1,2}\/[^'"]+)['"]/gm;
  const found = new Set(); let m;
  while ((m = re.exec(source))) found.add(m[1] ?? m[2]);
  // A choice between two modules names both: import(win ? './a.js' : './b.js').
  for (const call of source.matchAll(/(?:^|[^\w.])import\s*\(([^()]*)\)/g)) {
    for (const literal of call[1].matchAll(/['"](\.{1,2}\/[^'"]+)['"]/g)) found.add(literal[1]);
  }
  return [...found];
}

// Every relative import reachable from the entry points must be in the list.
export function missingImports(files, root = ROOT) {
  const have = new Set(files), missing = [], seen = new Set();
  const entries = files.filter((f) => f === 'src/server/server.js' || /^tools\/.+\.mjs$/.test(f));
  const visit = (rel, from) => {
    if (seen.has(rel)) return; seen.add(rel);
    if (!have.has(rel)) { missing.push(`${rel} (imported by ${from})`); return; }
    if (!/\.m?js$/.test(rel)) return;
    for (const imp of relativeImports(readFileSync(path.join(root, rel), 'utf8'))) {
      visit(path.posix.normalize(path.posix.join(path.posix.dirname(rel), imp)), rel);
    }
  };
  for (const e of entries) visit(e, 'entry');
  return missing;
}

// Every tools/*.mjs the README names must ship too, or the zip's README points at a
// tool the zip does not hold.
export function readmeToolsMissing(readme, files) {
  const have = new Set(files);
  const named = new Set([...String(readme).matchAll(/\btools\/[\w.-]+\.mjs\b/g)].map((m) => m[0]));
  return [...named].filter((t) => !have.has(t)).sort();
}

// Both checks: missing imports, then README tools missing from the list.
export function releaseProblems(files, root = ROOT) {
  const readme = existsSync(path.join(root, 'README.md')) ? readFileSync(path.join(root, 'README.md'), 'utf8') : '';
  return [...missingImports(files, root), ...readmeToolsMissing(readme, files).map((t) => `${t} (named in README.md)`), ...koffiProblems(root)];
}

// Minimal zip (PKZIP 2.0, deflate). entries: [{ name, data: Buffer, mode }].
export function makeZip(entries, date = new Date()) {
  const dosTime = (date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1);
  const dosDate = ((date.getFullYear() - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
  const locals = [], centrals = []; let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name, 'utf8'), body = zlib.deflateRawSync(e.data, { level: 9 }), crc = zlib.crc32(e.data);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0x0800, 6); lh.writeUInt16LE(8, 8);
    lh.writeUInt16LE(dosTime, 10); lh.writeUInt16LE(dosDate, 12); lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(body.length, 18); lh.writeUInt32LE(e.data.length, 22); lh.writeUInt16LE(name.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE((3 << 8) | 20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(0x0800, 8); ch.writeUInt16LE(8, 10);
    ch.writeUInt16LE(dosTime, 12); ch.writeUInt16LE(dosDate, 14); ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(body.length, 20); ch.writeUInt32LE(e.data.length, 24); ch.writeUInt16LE(name.length, 28);
    ch.writeUInt32LE(((e.mode ?? 0o644) | 0o100000) << 16 >>> 0, 38); ch.writeUInt32LE(offset, 42);
    locals.push(lh, name, body); centrals.push(ch, name);
    offset += lh.length + name.length + body.length;
  }
  const cd = Buffer.concat(centrals), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

// cmd.exe needs CRLF line endings in a batch file, so .cmd files are packed with them whatever the checkout has.
function packed(root, f) {
  const data = readFileSync(path.join(root, f));
  return f.endsWith('.cmd') ? Buffer.from(data.toString('latin1').replace(/\r?\n/g, '\r\n'), 'latin1') : data;
}

// The zip entries (name under the top folder, bytes, mode) after every check passes. Throws otherwise.
export function releaseEntries(root = ROOT) {
  const { name, version, files } = releaseFiles(root);
  const missing = releaseProblems(files, root);
  if (missing.length) throw new Error(`files missing from package.json "files" or the release set:\n  ${missing.join('\n  ')}`);
  const top = `${name}-${version}`;
  return { top, files, entries: files.map((f) => ({ name: `${top}/${f}`, data: packed(root, f), mode: f.endsWith('.sh') ? 0o755 : 0o644 })) };
}

export function buildRelease(root = ROOT, { outDir = path.join(root, 'dist') } = {}) {
  const { top, files, entries } = releaseEntries(root);
  const zip = makeZip(entries);
  mkdirSync(outDir, { recursive: true });
  const out = path.join(outDir, `${top}.zip`);
  writeFileSync(out, zip);
  return { out, files: files.length, bytes: zip.length };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    if (process.argv.includes('--check')) {
      const { files } = releaseFiles(), missing = releaseProblems(files);
      if (missing.length) { console.error(`missing:\n  ${missing.join('\n  ')}`); process.exit(1); }
      console.log(`ok: ${files.length} files, every import and every README tool present`);
    } else {
      const r = buildRelease();
      console.log(`${r.out}: ${r.files} files, ${(r.bytes / 1024).toFixed(0)} KiB`);
    }
  } catch (e) { console.error(e.message); process.exit(1); }
}
