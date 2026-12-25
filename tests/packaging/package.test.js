import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { releaseEntries, KOFFI_RUNTIME_FILES, KOFFI_PLATFORM_FILES } from '../../packaging/release.mjs';
import { belongs, makeTar } from '../../packaging/package.mjs';

test('packages: each system gets its own Koffi and start script only', () => {
  const at = 'flash-eraser-1/node_modules/@koromix/';
  assert.equal(belongs(`${at}koffi-win32-x64/index.js`, 'windows'), true);
  assert.equal(belongs(`${at}koffi-linux-x64/index.js`, 'windows'), false);
  assert.equal(belongs(`${at}koffi-linux-x64/index.js`, 'linux'), true);
  assert.equal(belongs(`${at}koffi-win32-arm64/index.js`, 'windows'), false);
  assert.equal(belongs('flash-eraser-1/start-linux.sh', 'windows'), false);
  assert.equal(belongs('flash-eraser-1/start-windows.cmd', 'linux'), false);
  assert.equal(belongs('flash-eraser-1/server.js', 'linux'), true);
});

test('packages: the archive holds each file with its mode, size, long name and a right header sum', () => {
  const long = `flash-eraser-1/${'folder/'.repeat(14)}file.js`;
  const entries = [{ name: 'flash-eraser-1/start-linux.sh', data: Buffer.from('#!/bin/sh\n'), mode: 0o755 }, { name: long, data: Buffer.alloc(513, 7) }];
  const t = makeTar(entries, new Date(0));
  let at = 0;
  for (const e of entries) {
    const text = (from, len) => t.toString('utf8', at + from, at + from + len).replace(/\0.*$/s, '');
    assert.equal([text(345, 155), text(0, 100)].filter(Boolean).join('/'), e.name);
    assert.equal(parseInt(text(100, 8), 8), e.mode ?? 0o644);
    assert.equal(parseInt(text(124, 12), 8), e.data.length);
    const head = Buffer.from(t.subarray(at, at + 512)), sum = parseInt(text(148, 8), 8);
    head.fill(0x20, 148, 156);
    assert.equal(head.reduce((a, b) => a + b, 0), sum);
    assert.deepEqual(t.subarray(at + 512, at + 512 + e.data.length), e.data);
    at += 512 + Math.ceil(e.data.length / 512) * 512;
  }
  assert.equal(t.length, at + 1024);
});

test('packages: start-windows.cmd is packed with CRLF lines, whatever line endings the checkout has', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'fe-crlf-'));
  try {
    writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'x', version: '1', files: ['start-windows.cmd', 'start-linux.sh'] }));
    for (const f of [...KOFFI_RUNTIME_FILES, ...KOFFI_PLATFORM_FILES]) { mkdirSync(path.dirname(path.join(root, f)), { recursive: true }); writeFileSync(path.join(root, f), ''); }
    writeFileSync(path.join(root, 'start-linux.sh'), '#!/bin/sh\nexit 0\n');
    for (const checkout of ['@echo off\ncd x\n', '@echo off\r\ncd x\r\n', '@echo off\r\ncd x\n']) {
      writeFileSync(path.join(root, 'start-windows.cmd'), checkout);
      const packed = Object.fromEntries(releaseEntries(root).entries.map((e) => [e.name, e.data.toString('latin1')]));
      assert.equal(packed['x-1/start-windows.cmd'], '@echo off\r\ncd x\r\n');
      assert.equal(packed['x-1/start-linux.sh'], '#!/bin/sh\nexit 0\n');
    }
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('packages: both start scripts and the Windows window use the Node.js in the package when it is there', () => {
  const read = (f) => readFileSync(new URL(f, import.meta.url), 'utf8');
  assert.match(read('../../start-linux.sh'), /\.\/node\/bin\/node/);
  assert.match(read('../../start-windows.cmd'), /node\\node\.exe/);
  assert.match(read('../../native/launcher/src/main.rs'), /find_app_root\(\)\.join\("node"\)\.join\("node\.exe"\)/);
});
