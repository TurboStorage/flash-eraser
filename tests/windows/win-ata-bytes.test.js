// Byte for byte, what the lowest call receives. The expected values are written out from ACS-4 r14 (7.33 SECURITY
// DISABLE PASSWORD, 7.35 SECURITY ERASE UNIT, 7.37 SECURITY SET PASSWORD, 7.38 SECURITY UNLOCK, and the SANITIZE
// DEVICE feature subcommands of 7.32) and, for the USB route, the CDB layout of hdparm 9.65 sgio.c (ATA_16: features
// at bytes 3/4, count 5/6, LBA 7..12, device 13, command 14). ACS-4 gives the password commands no COUNT; 1 is the
// one 512-byte block of the transfer, as hdparm sends it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { runAtaErase, recoverAtaDrive } from '../../src/ata/ata-erase-flow.js';
import { buildAtaPassThrough16, PROTOCOL } from '../../src/ata/sat-ata16.js';
import { bench, SERIAL, METHOD_IDS, setForeignPassword } from '../kits/ata-erase-test-kit.js';
import { rig, skip, goodMachine } from '../kits/win-ata-test-kit.js';
import { Secret } from '../../src/ata/ata-secret.js';
import { runAta } from '../../src/windows/win-ata-run.js';

// command -> [feature, count, LBA, 48-bit, data direction, data length]
const EXPECTED = {
  ec: [0x0000, 1, 0n, false, 'in', 512],
  b0: [0x00d0, 1, 0xc24f00n, false, 'in', 512],
  f1: [0, 1, 0n, false, 'out', 512],
  f2: [0, 1, 0n, false, 'out', 512],
  f3: [0, 0, 0n, false, 'none', 0],
  f4: [0, 1, 0n, false, 'out', 512],
  f6: [0, 1, 0n, false, 'out', 512],
  'b4:0000': [0x0000, 0, 0n, true, 'none', 0],                    // SANITIZE STATUS EXT
  'b4:0011': [0x0011, 0, 0x43727970n, true, 'none', 0],           // CRYPTO SCRAMBLE EXT, "Cryp"
  'b4:0012': [0x0012, 0, 0x426b4572n, true, 'none', 0],           // BLOCK ERASE EXT, "BkEr"
  'b4:0014': [0x0014, 1, 0x4f5700000000n, true, 'none', 0],       // OVERWRITE EXT, "OW", one pass
};
const keyOf = (regs) => (regs.command === 0xb4 ? `b4:${regs.feature.toString(16).padStart(4, '0')}` : regs.command.toString(16));

// The same commands through each route: every method, and unlock then disable on a locked drive.
async function everyCommand(busType) {
  const seen = [];
  const jobs = [
    ...METHOD_IDS.map((method) => ({ method })),
    { method: null, locked: true },
  ];
  for (const job of jobs) {
    const b = bench();
    if (job.locked) { setForeignPassword(b.sim, 'Their Pass 42'); b.sim.powerCycle(); }
    const r = rig({ sim: b.sim, machine: goodMachine({ disk: { BusType: busType } }) });
    try {
      const { io, session } = await r.open();
      const report = job.method
        ? await runAtaErase(io, { method: job.method, serial: SERIAL })
        : await recoverAtaDrive(io, { serial: SERIAL, action: 'unlock-disable', operatorPassword: { secret: new Secret('Their Pass 42'), identifier: 'user' } });
      await session.close();
      assert.equal(job.method ? report.ok : report.passwordRemoved, true, `${busType} ${job.method ?? 'unlock'}: ${report.error}`);
      seen.push(...r.drive.log.filter((e) => e.regs));
    } finally { r.done(); }
  }
  assert.deepEqual([...new Set(seen.map((e) => keyOf(e.regs)))].sort(), Object.keys(EXPECTED).sort());
  return seen;
}

test('ATA pass-through: every command register for register', { skip, timeout: 240000 }, async () => {
  for (const e of await everyCommand('SATA')) {
    const key = keyOf(e.regs);
    const [feature, count, lba, lba48, dir, length] = EXPECTED[key];
    assert.equal(e.ioctl, 0x4d02c, key);
    assert.equal(e.structLength, 48);
    assert.equal(e.flags, 0x01 | (dir === 'in' ? 0x02 : 0) | (dir === 'out' ? 0x04 : 0) | (lba48 ? 0x08 : 0), key);
    assert.equal(e.length, length, key);
    assert.equal(e.dataOffset, length ? 64 : 0, key);
    assert.deepEqual(e.cur, [feature & 0xff, count, Number(lba & 0xffn), Number((lba >> 8n) & 0xffn), Number((lba >> 16n) & 0xffn), 0x40, e.regs.command, 0], key);
    assert.deepEqual(e.prev, [0, 0, Number((lba >> 24n) & 0xffn), Number((lba >> 32n) & 0xffn), Number((lba >> 40n) & 0xffn), 0, 0, 0], key);
  }
});

test('USB: every command as the SAT ATA PASS-THROUGH (16) CDB, registers asked for', { skip, timeout: 240000 }, async () => {
  for (const e of await everyCommand('USB')) {
    const key = keyOf(e.regs);
    const [feature, count, lba, lba48, dir, length] = EXPECTED[key];
    assert.equal(e.ioctl, 0x4d004, key);
    assert.deepEqual([e.structLength, e.cdbLength, e.senseLength, e.length], [56, 16, 32, length], key);
    assert.equal(e.dataIn, { in: 1, out: 0, none: 2 }[dir], key);
    const protocol = { none: PROTOCOL.NON_DATA, in: PROTOCOL.PIO_IN, out: PROTOCOL.PIO_OUT }[dir];
    assert.deepEqual(e.cdb, buildAtaPassThrough16({ command: e.regs.command, feature, count, lba, lba48, protocol, ckCond: true }), key);
  }
});

test('USB: an adapter that returns no registers is unreadable, never success', { skip }, async () => {
  const b = bench();
  const r = rig({ sim: b.sim, machine: goodMachine({ disk: { BusType: 'USB' } }), fault: (e) => (e.regs ? { noRegisters: true } : null) });
  try {
    await assert.rejects(r.open(), /adapter returns no registers.*cannot be read/);
  } finally { r.done(); }
});

test('USB: the erase report warns that the adapter may reset and leave the drive locked', { skip }, async () => {
  const b = bench();
  const machine = goodMachine({ disk: { BusType: 'USB' } });
  const r = rig({ sim: b.sim, machine });
  const device = { path: machine.disks[0] && '\\\\.\\PhysicalDrive4000', model: 'Simulated SATA SSD', serial: SERIAL, reportedUniqueId: '5000000000000001', size: machine.disks[0].Size, bus: 'USB', system: false, boot: false };
  const { driveIdentity } = await import('../../src/erase/erase-confirm.js');
  const { openWindowsAtaHelper } = await import('../../src/windows/win-ata-io.js');
  try {
    const result = await runAta({
      method: 'ata-security-erase', expected: driveIdentity(device, SERIAL), onSecret: async () => true,
      deps: { discover: async () => [device], openHelper: (s) => openWindowsAtaHelper(s, r.helperDeps), ensureFolder: () => r.jobs, helperScript: (o) => r.script({ serial: o.serial }), store: r.store },
    });
    assert.equal(result.ok, true);
    assert.match(result.warnings[0], /USB adapter.*may reset/);
  } finally { r.done(); }
});
