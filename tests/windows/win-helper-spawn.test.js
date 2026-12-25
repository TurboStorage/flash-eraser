import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { helperEnv, spawnHelper } from '../../src/windows/win-helper-spawn.js';
import { writeScriptFile, scriptLoader, PS_LOADER_ARGS } from '../../src/windows/win-script-file.js';
import { runPowerShell } from '../kits/ps-fixture.js';

const skip = process.platform === 'win32' ? false : 'needs Windows';
const until = async (ok, ms) => { const end = Date.now() + ms; while (!ok()) { if (Date.now() > end) return false; await new Promise((r) => setTimeout(r, 200)); } return true; };

// A helper that is busy with a command for a few seconds, then reads its input, started by a Node of its own.
function start(dir) {
  const busy = path.join(dir, 'busy.ps1');
  const mark = path.join(dir, 'returned');
  writeFileSync(busy, `[Console]::Out.WriteLine('ready')\nStart-Sleep 6\nSet-Content -LiteralPath '${mark}' -Value 1\nwhile ([Console]::In.ReadLine() -ne $null) { }\n`);
  const parent = path.join(dir, 'parent.mjs');
  writeFileSync(parent, `import { spawn, execFileSync } from 'node:child_process';
import { spawnHelper } from ${JSON.stringify(pathToFileURL(path.resolve('win-helper-spawn.js')).href)};
const c = spawnHelper(spawn, { file: ${JSON.stringify(busy)} }, () => ['-NoProfile', '-NonInteractive', '-Command', "$ErrorActionPreference = 'Stop'\\n& ([ScriptBlock]::Create((Get-Content -Raw -LiteralPath '" + ${JSON.stringify(busy)} + "')))"]);
c.stdout.on('data', (d) => process.stdout.write(d));
c.on('exit', (code) => console.log('helper exit ' + code));
process.stdin.on('data', () => c.stdin.end());
`);
  const node = spawn(process.execPath, [parent], { stdio: ['pipe', 'pipe', 'ignore'] });
  let out = '';
  node.stdout.on('data', (d) => { out += d; });
  return { node, mark, output: () => out };
}

test('the helper outlives a Node that is killed during a command', { skip, timeout: 60000 }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-spawn-'));
  try {
    const t = start(dir);
    assert.equal(await until(() => t.output().includes('ready'), 30000), true);
    t.node.kill();
    assert.equal(await until(() => existsSync(t.mark), 20000), true, 'the command returned in the helper');
  } finally { rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 200 }); }
});

test('a normal end still ends the helper', { skip, timeout: 60000 }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-spawn-'));
  try {
    const t = start(dir);
    assert.equal(await until(() => t.output().includes('ready'), 30000), true);
    t.node.stdin.write('end');
    assert.equal(await until(() => t.output().includes('helper exit 0'), 30000), true, t.output());
    t.node.kill();
  } finally { rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 200 }); }
});

test('the helper gets the cleaned environment and compiles in the folder of its script', () => {
  const env = helperEnv({ file: path.join('D:', 'scripts', 'one', 's.ps1') }, { COR_ENABLE_PROFILING: '1', COR_PROFILER: '{x}', PSModulePath: 'D:\\mine', Path: 'D:\\mine', TEMP: 'D:\\temp', USERNAME: 'u' });
  for (const k of ['COR_ENABLE_PROFILING', 'COR_PROFILER', 'Path']) assert.equal(env[k], undefined, k);
  assert.doesNotMatch(env.PSModulePath + env.PATH, /mine/);
  assert.equal(env.TEMP, path.join('D:', 'scripts', 'one'));
  assert.equal(env.TMP, env.TEMP);
});

// The real loader, with the current user as the trusted owner; only the folder is made without its admin descriptor.
test('the real loader runs a script that compiles C# and reads its input', { skip, timeout: 120000 }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-spawn-'));
  try {
    const me = runPowerShell('[Security.Principal.WindowsIdentity]::GetCurrent().User.Value').trim();
    const script = `Add-Type -TypeDefinition 'public static class FeProbe { public static string Twice(string s) { return s + s; } }'
[Console]::Out.WriteLine([FeProbe]::Twice([Console]::In.ReadLine()))`;
    const written = writeScriptFile(script, { base: path.join(dir, 'scripts'), top: dir, create: (d) => mkdirSync(d) });
    execFileSync('icacls.exe', [written.file, '/inheritance:r', '/grant:r', `*${me}:(F)`], { windowsHide: true });
    const child = spawnHelper(spawn, written, (w) => [...PS_LOADER_ARGS, scriptLoader(w, { testOwnerSid: me })]);
    let out = '', err = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { err += d; });
    const ended = new Promise((resolve) => child.on('close', resolve));
    child.stdin.end('ab\n');
    assert.equal(await ended, 0, err);
    assert.equal(out.trim(), 'abab');
  } finally { rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 200 }); }
});
