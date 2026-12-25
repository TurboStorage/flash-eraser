import { listenSafe } from '../../src/server/listen-safe.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { decodeSmartTemps, decodeThresholds, parseBlockStat, windowsMonitorScript, startMonitor } from '../../src/drives/monitor.js';
import { createServer } from '../../src/server/server.js';

const smart = ({ k = 335, warnMin = 10, critMin = 0, t1 = 3, t2 = 0, t1s = 40, t2s = 0, sensors = [330, 340] } = {}) => {
  const b = Buffer.alloc(512); b.writeUInt16LE(k, 1); b.writeUInt32LE(warnMin, 192); b.writeUInt32LE(critMin, 196);
  sensors.forEach((s, i) => b.writeUInt16LE(s, 200 + i * 2));
  b.writeUInt32LE(t1, 216); b.writeUInt32LE(t2, 220); b.writeUInt32LE(t1s, 224); b.writeUInt32LE(t2s, 228); return b;
};

test('SMART temperature, sensors, warning/critical time and throttle counters decode', () => {
  const d = decodeSmartTemps(smart());
  assert.equal(d.temperatureC, 62); assert.deepEqual(d.sensors, [{ sensor: 1, celsius: 57 }, { sensor: 2, celsius: 67 }]);
  assert.equal(d.warningTempMinutes, 10); assert.equal(d.throttle1Transitions, 3); assert.equal(d.throttle1Seconds, 40);
  assert.equal(decodeSmartTemps(Buffer.alloc(10)), null);
  const id = Buffer.alloc(4096); id.write('Test SSD', 24, 'latin1'); id.writeUInt16LE(348, 266); id.writeUInt16LE(358, 268);
  assert.deepEqual(decodeThresholds(id), { warningC: 75, criticalC: 85 });
});

test('Linux block stat: sectors read (field 3) and written (field 7) in 512-byte units', () => {
  assert.deepEqual(parseBlockStat('  100 0 2000 50 300 0 4000 70 0 80 120'), { readBytes: 2000 * 512, writeBytes: 4000 * 512 });
  assert.equal(parseBlockStat('1 2'), null);
});

test('Windows sampler script: validated inputs, query-only reads, no writes', () => {
  const s = windowsMonitorScript(1, 1000);
  assert.match(s, /Query\(\$h, \$p, 2, 2, 0, 512\)/); assert.match(s, /Disk Write Bytes\/sec/); assert.match(s, /Start-Sleep -Milliseconds 1000/);
  assert.doesNotMatch(s, /WriteFile|SetOffline|Pass\(/);
  assert.throws(() => windowsMonitorScript(1, 100), /interval/); assert.throws(() => windowsMonitorScript(-1, 1000), /disk/);
});

test('Windows monitor parses the sampler lines into decoded events and stops the child', () => {
  const stdout = new PassThrough(), child = Object.assign(new EventEmitter(), { stdout, stderr: new PassThrough(), killed: false, kill() { this.killed = true; } });
  const id = Buffer.alloc(4096); id.write('Test SSD', 24, 'latin1'); id.writeUInt16LE(348, 266); id.writeUInt16LE(358, 268);
  const events = [];
  const m = startMonitor({ path: '\\\\.\\PhysicalDrive1' }, { platform: 'win32', onEvent: (e) => events.push(e), spawnFn: (exe, args) => { assert.match(args[3], /\$disk = 1/); return child; } });
  stdout.write(JSON.stringify({ kind: 'start', identify: id.toString('base64'), counterInstance: '1' }) + '\n');
  stdout.write(JSON.stringify({ kind: 'sample', t: 5, writeBps: 1.2e9, readBps: 0, smart: smart().toString('base64') }) + '\n{"kind":"sam');
  stdout.write('ple","t":6,"writeBps":1e9,"readBps":1,"smart":null}\n');
  assert.equal(events[0].warningC, 75); assert.equal(events[0].speedSource, 'PhysicalDisk(1)');
  assert.equal(events[1].temperatureC, 62); assert.equal(events[1].writeBps, 1.2e9);
  assert.equal(events[2].t, 6); assert.equal(events[2].temperatureC, null);
  m.stop(); assert.equal(child.killed, true);
  assert.throws(() => startMonitor({ path: '/dev/sda' }, { platform: 'win32', onEvent() {} }), /disk number/);
});

test('Windows monitor: a reading the busy drive misses does not end the readings', async () => {
  const events = [], answers = [{ temperatureC: 60, t: 1 }, null, null, { temperatureC: 66, t: 4 }]; let calls = 0, m;
  await new Promise((resolve, reject) => {
    const late = setTimeout(() => reject(new Error(`only ${calls} attempts`)), 5000);
    m = startMonitor({ path: '\\\\.\\PhysicalDrive9' }, { platform: 'win32', intervalMs: 500, spawnFn: () => { throw new Error('no second sampler'); }, onEvent: (e) => { events.push(e); if (e.temperatureC === 66) { clearTimeout(late); resolve(); } },
      nativeProbe: async () => { const d = answers[calls++]; return d ? { used: true, ok: true, data: d } : { used: true, ok: false, error: 'busy' }; } });
  }).finally(() => m.stop());
  assert.deepEqual(events.filter((e) => e.kind === 'sample').map((e) => e.temperatureC), [60, 66]); assert.equal(events.filter((e) => e.kind === 'start').length, 1);
});

test('Linux monitor reads sysfs only and turns counters into bytes per second', async () => {
  const files = { '/sys/block/nvme0n1/stat': ['0 0 0 0 0 0 0', '0 0 2000 0 0 0 4000'], '/sys/class/nvme/nvme0/hwmon3/temp1_input': ['55000', '56000'] };
  let reads = 0;
  const fs = { readdir: async (p) => (p === '/sys/class/nvme/nvme0' ? ['hwmon3', 'device'] : ['temp1_input', 'name']), readFile: async (p) => { const v = files[p]; return v[Math.min(v.length - 1, Math.floor(reads++ / 2))]; } };
  let t = 0; const events = [];
  const m = startMonitor({ path: '/dev/nvme0n1' }, { platform: 'linux', intervalMs: 500, fs, now: () => (t += 1000), onEvent: (e) => events.push(e) });
  await new Promise((r) => setTimeout(r, 700)); m.stop();
  assert.equal(events[0].tempSource, 'hwmon');
  const s = events.filter((e) => e.kind === 'sample');
  assert.equal(s[0].temperatureC, 55); assert.equal(s[0].writeBps, null);
  assert.equal(s[1].writeBps, 4000 * 512); assert.equal(s[1].readBps, 2000 * 512);
});

test('server streams monitor events, requires the header, allows one monitor at a time', async () => {
  const dev = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', serial: 'S1', model: 'M', size: 1 };
  let stopped = 0, emit = null;
  const server = createServer({ discoverDevices: async () => [dev], platform: 'win32', monitor: (d, { onEvent }) => { emit = onEvent; setTimeout(() => onEvent({ kind: 'start', warningC: 75 }), 5); return { stop() { stopped++; } }; } });
  await listenSafe(server);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const inv = await (await fetch(`${base}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    const url = `${base}/api/monitor?device=disk-1&snapshot=${inv.snapshotId}&interval=1000`;
    assert.equal((await fetch(url)).status, 403);
    const ac = new AbortController();
    const r = await fetch(url, { headers: { 'X-Flash-Eraser-Request': 'monitor' }, signal: ac.signal });
    assert.equal(r.status, 200); assert.match(r.headers.get('content-type'), /ndjson/);
    const busy = await fetch(url, { headers: { 'X-Flash-Eraser-Request': 'monitor' } });
    assert.equal(busy.status, 429);
    const reader = r.body.getReader(); const first = new TextDecoder().decode((await reader.read()).value);
    assert.equal(JSON.parse(first.trim()).kind, 'start');
    emit({ kind: 'sample', t: 1, temperatureC: 50 });
    const second = new TextDecoder().decode((await reader.read()).value);
    assert.equal(JSON.parse(second.trim()).temperatureC, 50);
    ac.abort(); await new Promise((res) => setTimeout(res, 50));
    assert.equal(stopped, 1);
    const again = await fetch(url, { headers: { 'X-Flash-Eraser-Request': 'monitor' } });
    assert.equal(again.status, 200); await again.body.cancel();
  } finally { server.close(); }
});
