import test from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { releaseFiles, missingImports, relativeImports, makeZip, koffiProblems } from '../../packaging/release.mjs';

test('release: every relative import reachable from server.js and the shipped tools is in package.json files', () => {
  const { files } = releaseFiles();
  assert.ok(files.includes('src/server/server.js') && files.includes('start-windows.cmd') && files.includes('LICENSE'));
  assert.ok(!files.some((f) => f.endsWith('.test.js')), 'tests are not shipped');
  assert.deepEqual(missingImports(files), []);
});

test('release: import scanner finds static, re-export, bare and literal dynamic imports, not packages', () => {
  const src = `import a from './a.js';\nimport { b } from "../b.js";\nexport { c } from './c.js';\nimport './side.js';\nconst d = await import('./d.js');\nimport fs from 'node:fs';`;
  assert.deepEqual(relativeImports(src).sort(), ['../b.js', './a.js', './c.js', './d.js', './side.js']);
});

test('release: the zip round-trips (names, contents, CRC, Unix mode for .sh)', () => {
  const entries = [{ name: 'fe/a.txt', data: Buffer.from('hello hello hello') }, { name: 'fe/run.sh', data: Buffer.from('#!/bin/sh\n'), mode: 0o755 }];
  const z = makeZip(entries, new Date(2026, 10, 22, 12, 0, 0));
  const endAt = z.length - 22;
  assert.equal(z.readUInt32LE(endAt), 0x06054b50);
  assert.equal(z.readUInt16LE(endAt + 10), 2);
  let cd = z.readUInt32LE(endAt + 16);
  for (const e of entries) {
    assert.equal(z.readUInt32LE(cd), 0x02014b50);
    const nlen = z.readUInt16LE(cd + 28), local = z.readUInt32LE(cd + 42), mode = z.readUInt32LE(cd + 38) >>> 16;
    assert.equal(z.toString('utf8', cd + 46, cd + 46 + nlen), e.name);
    assert.equal(mode & 0o777, e.mode ?? 0o644);
    const lnlen = z.readUInt16LE(local + 26), csize = z.readUInt32LE(local + 18), crc = z.readUInt32LE(local + 14);
    const data = zlib.inflateRawSync(z.subarray(local + 30 + lnlen, local + 30 + lnlen + csize));
    assert.deepEqual(data, e.data); assert.equal(crc, zlib.crc32(e.data));
    cd += 46 + nlen;
  }
});

// ---- Koffi in the release (Linux x64 and arm64 glibc only) ------------------------

// Reads the central directory of a zip made by makeZip: names and uncompressed sizes.
function zipManifest(z) {
  const endAt = z.length - 22;
  assert.equal(z.readUInt32LE(endAt), 0x06054b50);
  const out = [];
  let cd = z.readUInt32LE(endAt + 16);
  for (let i = 0; i < z.readUInt16LE(endAt + 10); i++) {
    const nlen = z.readUInt16LE(cd + 28);
    out.push({ name: z.toString('utf8', cd + 46, cd + 46 + nlen), size: z.readUInt32LE(cd + 24) });
    cd += 46 + nlen + z.readUInt16LE(cd + 30) + z.readUInt16LE(cd + 32);
  }
  return out;
}

test('release: the file list carries the Koffi runtime and only the Linux and Windows x64 and arm64 binaries', async () => {
  const { KOFFI_RUNTIME_FILES, KOFFI_PLATFORM_FILES, releaseFiles: list } = await import('../../packaging/release.mjs');
  const files = list().files;
  for (const f of [...KOFFI_RUNTIME_FILES, ...KOFFI_PLATFORM_FILES]) assert.ok(files.includes(f), f);
  assert.deepEqual(KOFFI_PLATFORM_FILES.filter((f) => f.endsWith('koffi.node')).sort(), [
    'node_modules/@koromix/koffi-linux-arm64/linux_arm64/koffi.node',
    'node_modules/@koromix/koffi-linux-x64/linux_x64/koffi.node',
    'node_modules/@koromix/koffi-win32-arm64/win32_arm64/koffi.node',
    'node_modules/@koromix/koffi-win32-x64/win32_x64/koffi.node',
  ]);
});

// On Linux, a plain npm install has only the x64 Koffi binary: when a Koffi file is missing the check skips and the
// reason names the install step (koffiProblems); FE_RELEASE_CHECK=1 runs it anyway. Where the release is built
// (Windows), or when both binaries are present, it runs, and a missing binary fails with the install command.
const koffiSkip = process.platform === 'linux' && process.env.FE_RELEASE_CHECK !== '1' && koffiProblems().length ? `Linux: ${koffiProblems()[0]}; FE_RELEASE_CHECK=1 runs this check anyway` : false;
test('release: the zip manifest contains Koffi, four .node binaries (glibc and Windows, x64 and arm64), no other platform, and stays small', { skip: koffiSkip }, async () => {
  const { releaseEntries, makeZip, KOFFI_RUNTIME_FILES, KOFFI_PLATFORM_FILES } = await import('../../packaging/release.mjs');
  const { top, entries } = releaseEntries();
  const manifest = zipManifest(makeZip(entries));
  const names = new Set(manifest.map((m) => m.name));
  for (const f of [...KOFFI_RUNTIME_FILES, ...KOFFI_PLATFORM_FILES]) assert.ok(names.has(`${top}/${f}`), `zip lacks ${f}`);
  const nodeFiles = manifest.map((m) => m.name).filter((n) => n.endsWith('.node'));
  assert.deepEqual(nodeFiles.sort(), [
    `${top}/node_modules/@koromix/koffi-linux-arm64/linux_arm64/koffi.node`,
    `${top}/node_modules/@koromix/koffi-linux-x64/linux_x64/koffi.node`,
    `${top}/node_modules/@koromix/koffi-win32-arm64/win32_arm64/koffi.node`,
    `${top}/node_modules/@koromix/koffi-win32-x64/win32_x64/koffi.node`,
  ]);
  const koffiNames = manifest.map((m) => m.name).filter((n) => n.includes('/node_modules/'));
  assert.ok(!koffiNames.some((n) => /darwin|musl|freebsd|openbsd|android|riscv|ppc|loong|ia32|koffi-linux-arm\/|koffi-linux-ia32/.test(n)), 'another platform or musl is in the zip');
  assert.ok(!koffiNames.some((n) => /\/(doc|src\/koffi\/src\/abi|vendor|lib\/native)\//.test(n)), 'Koffi sources or docs are in the zip');
  const payload = manifest.filter((m) => m.name.includes('/node_modules/')).reduce((s, m) => s + m.size, 0);
  assert.ok(payload < 6 * 1024 * 1024, `Koffi payload ${payload} bytes is over 6 MiB`);
});

test('release: a missing Koffi binary is reported by name and the build refuses', async () => {
  const { koffiProblems, KOFFI_RUNTIME_FILES, KOFFI_PLATFORM_FILES } = await import('../../packaging/release.mjs');
  const problems = koffiProblems('E:/no-such-folder-for-release-test');
  assert.equal(problems.length, KOFFI_RUNTIME_FILES.length + KOFFI_PLATFORM_FILES.length, 'every runtime and platform file is reported');
  assert.ok(problems.some((p) => p.startsWith('node_modules/@koromix/koffi-linux-x64/linux_x64/koffi.node')));
});
