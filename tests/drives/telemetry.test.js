import test from 'node:test';
import assert from 'node:assert/strict';
import { telemetrySupport, decodeTimestamp, decodeTelemetryHeader, telemetryLength, decodePelHeader, decodePelEvents, eraseHistory,
  validateOp, windowsScript, linuxArgs, readTelemetry, readPersistentEvents } from '../../src/drives/telemetry.js';
import { main, parseArgs } from '../../tools/telemetry.mjs';

const ts = (ms, origin = 1) => { const b = Buffer.alloc(8); b.writeUInt32LE(ms % 2 ** 32, 0); b.writeUInt16LE(Math.floor(ms / 2 ** 32), 4); b[6] = origin << 1; return b; };

function telemetryHeader({ a1 = 3, a2 = 10, a3 = 20, a4 = 0, hostGen = 5, ctrlAvail = 0 } = {}) {
  const b = Buffer.alloc(512); b[0] = 7; b[5] = 0x38; b[6] = 0x6b; b[7] = 0x00;
  b.writeUInt16LE(a1, 8); b.writeUInt16LE(a2, 10); b.writeUInt16LE(a3, 12); b.writeUInt32LE(a4, 16);
  b[381] = hostGen; b[382] = ctrlAvail; b[383] = 2; b[400] = 0xab; return b;
}

function event(type, data, { vendor = Buffer.alloc(0), when = Date.UTC(2026, 10, 21, 12) } = {}) {
  const h = Buffer.alloc(24); h[0] = type; h[1] = 1; h[2] = 21; h.writeUInt16LE(1, 4); ts(when).copy(h, 6);
  h.writeUInt16LE(vendor.length, 20); h.writeUInt16LE(vendor.length + data.length, 22);
  return Buffer.concat([h, vendor, data]);
}

function pelLog(events) {
  const body = Buffer.concat(events), h = Buffer.alloc(512);
  h[0] = 0x0d; h.writeUInt32LE(events.length, 4); h.writeBigUInt64LE(BigInt(512 + body.length), 8); h[16] = 1; h.writeUInt16LE(512, 18);
  ts(Date.UTC(2026, 10, 22)).copy(h, 20); h[28] = 0x10; h.writeBigUInt64LE(42n, 44); h.writeUInt16LE(0x1987, 52);
  h.write('SERIAL123', 56, 'latin1'); h.write('Test Model', 76, 'latin1'); h.writeUInt16LE(3, 372); h.writeUInt32LE(1 << 18, 374);
  h[480] = 0b00000110; h[481] = 0b00000111; return Buffer.concat([h, body]);
}

test('support bits come from Identify LPA and timestamps decode', () => {
  const id = Buffer.alloc(4096); id[261] = 0x08 | 0x10; id[77] = 9;
  assert.deepEqual(telemetrySupport(id), { telemetry: true, persistentEvent: true, dataArea4: false, extendedData: false, lpa: 0x18, mdtsUnits: 9 });
  assert.equal(telemetrySupport(null).telemetry, null);
  const t = decodeTimestamp(ts(Date.UTC(2026, 0, 2)), 0);
  assert.equal(t.iso, '2026-01-02T00:00:00.000Z'); assert.equal(t.origin, 'set by host');
  assert.equal(decodeTimestamp(ts(5000, 0), 0).iso, null);
});

test('telemetry header decodes areas, generations and reason; length respects area and cap', () => {
  const h = decodeTelemetryHeader(telemetryHeader({ ctrlAvail: 1 }));
  assert.equal(h.logId, 7); assert.equal(h.ieeeOui, '006b38'); assert.deepEqual(h.lastBlock, { area1: 3, area2: 10, area3: 20, area4: 0 });
  assert.deepEqual(h.bytesThrough.slice(0, 3), [2048, 5632, 10752]); assert.equal(h.hostGeneration, 5); assert.equal(h.controllerDataAvailable, true);
  assert.match(h.reasonId, /^0{32}ab/);
  assert.equal(telemetryLength(h, 0), 512); assert.equal(telemetryLength(h, 1), 2048); assert.equal(telemetryLength(h, 3), 10752);
  assert.throws(() => telemetryLength(h, 4), /area 4/); assert.throws(() => telemetryLength(h, 3, { maxBytes: 4096 }), /limit/);
  assert.throws(() => decodeTelemetryHeader(Buffer.alloc(100)), RangeError);
});

test('persistent event log header and events decode, with erase history', () => {
  const sanStart = Buffer.alloc(12); sanStart.writeUInt32LE(0x2, 4);
  const sanDone = Buffer.alloc(8); sanDone.writeUInt16LE(0xffff, 0); sanDone.writeUInt16LE(1, 2);
  const fwc = Buffer.alloc(24); fwc.write('OLDFW001', 0, 'latin1'); fwc.write('NEWFW002', 8, 'latin1'); fwc[16] = 1; fwc[17] = 2;
  const por = Buffer.alloc(8 + 36); por.write('NEWFW002', 0, 'latin1'); por.writeUInt16LE(1, 8); por.writeUInt32LE(77, 24);
  const fmtDone = Buffer.alloc(12); fmtDone[5] = 0;
  const log = pelLog([event(0x04, por), event(0x02, fwc, { vendor: Buffer.from([1, 2, 3, 4]) }), event(0x09, sanStart), event(0x0a, sanDone), event(0x08, fmtDone), event(0xde, Buffer.from('abcd'))]);
  const h = decodePelHeader(log);
  assert.equal(h.totalEvents, 6); assert.equal(h.serial, 'SERIAL123'); assert.equal(h.model, 'Test Model'); assert.equal(h.powerOnHours, '10');
  assert.equal(h.powerCycles, '42'); assert.equal(h.pciVendor, '1987'); assert.equal(h.generation, 3); assert.equal(h.reportingContext.exists, true);
  assert.deepEqual(h.supportedEvents, [1, 2, 8, 9, 10]);
  const { events, problems } = decodePelEvents(log, h);
  assert.deepEqual(problems, []); assert.equal(events.length, 6);
  assert.equal(events[0].decoded.firmware, 'NEWFW002'); assert.equal(events[0].decoded.controllers[0].powerCycles, 77);
  assert.equal(events[1].vendorInfo, '01020304'); assert.equal(events[1].decoded.oldFirmware, 'OLDFW001'); assert.equal(events[1].decoded.newFirmware, 'NEWFW002');
  assert.equal(events[2].decoded.action, 'block erase'); assert.equal(events[3].decoded.result, 'completed successfully');
  assert.equal(events[4].decoded.status, 'success'); assert.equal(events[5].typeName, 'vendor specific'); assert.equal(events[5].dataHex, '61626364');
  const hist = eraseHistory(events);
  assert.deepEqual(hist.map(e => e.what), ['firmware commit', 'sanitize start', 'sanitize completion', 'Format NVM completion']);
  assert.equal(hist[0].when, '2026-11-21T12:00:00.000Z');
});

test('a corrupt event length stops the walk with a note instead of reading past the log', () => {
  const log = pelLog([event(0x0d, Buffer.from([90, 85])), event(0x0d, Buffer.from([91, 85]))]);
  log.writeUInt16LE(60000, 512 + 26 + 22); // second event's length
  const { events, problems } = decodePelEvents(log);
  assert.equal(events.length, 1); assert.equal(events[0].decoded.overTemperatureC, 90); assert.match(problems[0], /event 1: lengths out of range/);
});

test('read ops are validated and built for both platforms', () => {
  assert.throws(() => validateOp({ name: 'x', logId: 0x02, lsp: 0, offset: 0, length: 512 }), RangeError);
  assert.throws(() => validateOp({ name: 'x', logId: 0x07, lsp: 0, offset: 2, length: 512 }), RangeError);
  assert.throws(() => validateOp({ name: 'x', logId: 0x08, lsp: 1, offset: 0, length: 512 }), /not defined/);
  assert.throws(() => validateOp({ name: "x';rm", logId: 0x07, lsp: 0, offset: 0, length: 512 }), RangeError);
  const s = windowsScript(1, [{ name: 'header', logId: 7, lsp: 0, offset: 0, length: 512 }]);
  assert.match(s, /\[void\]\$ops\.Add\(@\('header',7,0,0,512,4096\)\)/); assert.match(s, /PhysicalDrive" \+ disk/); assert.match(s, /1 \| \(lsp << 1\)/);
  assert.throws(() => windowsScript(-1, []), RangeError);
  assert.deepEqual(linuxArgs('/dev/nvme0', { name: 'b', logId: 0x0d, lsp: 1, offset: 512, length: 4096 }),
    ['get-log', '/dev/nvme0', '--log-id=13', '--log-len=4096', '--lpo=512', '--lsp=1', '--xfer-len=4096', '--rae', '-b']);
  assert.throws(() => linuxArgs('/dev/nvme0n1', { name: 'b', logId: 7, lsp: 0, offset: 0, length: 512 }), /controller/);
});

// Fake nvme-cli: serves a log buffer by --log-id/--lpo/--log-len and records calls.
function fakeNvme(logs, calls, { fail = () => false } = {}) {
  return async (exe, args) => {
    const get = k => Number(args.find(x => x.startsWith(`--${k}=`)).split('=')[1]);
    const id = get('log-id'), off = get('lpo'), len = get('log-len'), lsp = get('lsp');
    calls.push([id, lsp, off, len]);
    if (fail(id, lsp, off)) { const e = new Error('fail'); e.stderr = 'NVMe status: INVALID_LOG_PAGE'; throw e; }
    const buf = typeof logs[id] === 'function' ? logs[id]() : logs[id];
    const out = Buffer.alloc(len); buf.copy(out, 0, off, Math.min(buf.length, off + len)); return { stdout: out };
  };
}
const linux = { platform: 'linux', controller: '/dev/nvme0' };
const X = { extendedData: true };

test('telemetry read: header only by default, data through an area, generation check', async () => {
  const log = Buffer.concat([telemetryHeader(), Buffer.alloc(20 * 512, 0x5a)]);
  const calls = [];
  const r0 = await readTelemetry(linux, { execute: fakeNvme({ 7: log }, calls) });
  assert.equal(r0.data.length, 512); assert.deepEqual(calls, [[7, 0, 0, 512]]);
  const r1 = await readTelemetry(linux, { ...X, area: 2, execute: fakeNvme({ 7: log }, calls) });
  assert.equal(r1.data.length, 5632); assert.equal(r1.consistent, true); assert.equal(r1.data[600], 0x5a);
  assert.deepEqual(calls.slice(1), [[7, 0, 0, 512], [7, 0, 512, 5120], [7, 0, 0, 512]]);
  let n = 0; const changing = () => (n++ < 1 ? log : Buffer.concat([telemetryHeader({ hostGen: 6 }), log.subarray(512)]));
  assert.equal((await readTelemetry(linux, { ...X, area: 1, execute: fakeNvme({ 7: changing }, []) })).consistent, false);
  const c2 = []; await readTelemetry(linux, { create: true, execute: fakeNvme({ 7: log }, c2) }); assert.deepEqual(c2[0], [7, 1, 0, 512]);
  const noExt = await readTelemetry(linux, { area: 2, execute: fakeNvme({ 7: log }, []) });
  assert.equal(noExt.status, 'partial'); assert.match(noExt.reason, /LPA bit 2/); assert.equal(noExt.data.length, 512);
  const zero = await readTelemetry(linux, { execute: fakeNvme({ 7: Buffer.alloc(512) }, []) });
  assert.equal(zero.status, 'unavailable'); assert.match(zero.reason, /not log 0x7/);
  await assert.rejects(readTelemetry(linux, { log: 'controller', create: true, execute: fakeNvme({ 8: log }, []) }), /host-initiated/);
});

test('persistent event read establishes, reads the body and always releases', async () => {
  const log = pelLog([event(0x0a, Buffer.from([0xff, 0xff, 1, 0, 0, 0, 0, 0]))]);
  const calls = [];
  const r = await readPersistentEvents(linux, { ...X, execute: fakeNvme({ 0x0d: log }, calls) });
  assert.equal(r.status, 'reported'); assert.equal(r.released, true); assert.equal(r.history[0].result, 'completed successfully');
  assert.deepEqual(calls.map(c => c[1]), [1, 0, 2]);
  const c2 = [];
  const bad = await readPersistentEvents(linux, { ...X, execute: fakeNvme({ 0x0d: log }, c2, { fail: (id, lsp) => lsp === 1 }) });
  assert.equal(bad.status, 'unavailable'); assert.match(bad.reason, /INVALID_LOG_PAGE/); assert.deepEqual(c2.map(c => c[1]), [1, 2]);
  const c3 = [];
  const part = await readPersistentEvents(linux, { ...X, execute: fakeNvme({ 0x0d: log }, c3, { fail: (id, lsp, off) => lsp === 0 && off === 512 }) });
  assert.equal(part.status, 'partial'); assert.equal(part.released, true); assert.match(part.problems.join(), /body read failed/);
  const c4 = [];
  const noExt = await readPersistentEvents(linux, { execute: fakeNvme({ 0x0d: log }, c4) });
  assert.equal(noExt.status, 'partial'); assert.match(noExt.problems[0], /LPA bit 2/); assert.deepEqual(c4.map(c => c[1]), [1, 2]);
});

test('CLI: create is a dry run without --execute; options are checked; events print history', async () => {
  assert.throws(() => parseArgs(['--log', 'controller', '--create']), /host log only/);
  assert.throws(() => parseArgs(['--events', '--area', '2']), /cannot be combined/);
  const id = Buffer.alloc(4096); id[261] = 0x1c;
  const dev = { path: '\\\\.\\PhysicalDrive1', model: 'M', serial: 'S' };
  const info = { status: 'reported', identity: { result: 'match' }, rawHex: { identifyController: id.toString('hex') } };
  const lines = []; const out = l => lines.push(l);
  let sent = 0;
  const deps = { discover: async () => [dev], queryNvme: async () => info, readTelemetry: async () => { sent++; return { status: 'reported', header: decodeTelemetryHeader(telemetryHeader()), data: Buffer.alloc(512) }; },
    readPersistentEvents: async () => readPersistentEvents(linux, { ...X, execute: fakeNvme({ 0x0d: pelLog([event(0x09, Buffer.alloc(12))]) }, []) }) };
  const r = await main(['--disk', '1', '--create'], { platform: 'win32', out, deps });
  assert.equal(r.dryRun, true); assert.equal(sent, 0); assert.match(lines.join('\n'), /replaces the snapshot/);
  await main(['--disk', '1'], { platform: 'win32', out, deps }); assert.equal(sent, 1);
  lines.length = 0; await main(['--disk', '1', '--events'], { platform: 'win32', out, deps });
  assert.match(lines.join('\n'), /sanitize start/); assert.match(lines.join('\n'), /Context released\s+yes/);
  const noSupport = { ...info, rawHex: { identifyController: Buffer.alloc(4096).toString('hex') } };
  await assert.rejects(main(['--disk', '1', '--events'], { platform: 'win32', out, deps: { ...deps, queryNvme: async () => noSupport } }), /LPA bit 4/);
  await assert.rejects(main(['--disk', '1'], { platform: 'win32', out, deps: { ...deps, queryNvme: async () => ({ ...info, identity: { result: 'mismatch' } }) } }), /identity/);
});
