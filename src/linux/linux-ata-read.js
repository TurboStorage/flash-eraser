// Linux SATA reads. Two transports, one allowlist (ata-commands.js):
//   - data reads (IDENTIFY, SMART, GPL directory): one allowlisted read through sg_raw (sg3_utils) as SAT ATA
//     PASS-THROUGH (16), data-in, the same way bridges.js reads USB bridges. CDB from sat-cdb.js.
//   - DCO IDENTIFY (B1h/C2h, data-in) and the register-return reads (78h, 27h, F8h): SG_IO through
//     runSgIoInWorker (linux-sgio.js) with the SAT CDB from sat-ata16.js. Register returns come back as the
//     ATA Status Return descriptor 09h in sense (CK_COND), parsed by sat-ata16.js.
// The caller of each function names the disk; the fd is opened here (read-only) and closed in finally.
// Opening the device needs root (a sudo policy that allows only nvme); no privilege is added here.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { open as fsOpen } from 'node:fs/promises';
import { linuxSgRawArgs } from '../drives/bridges.js';
import { satReadCdb } from '../ata/sat-cdb.js';
import { buildAtaRead } from '../ata/ata-commands.js';
import { blankBlock } from '../ata/ata.js';
import { runSgIoInWorker } from './linux-sgio.js';
import { buildAtaPassThrough16, parseAtaStatusReturn, PROTOCOL } from '../ata/sat-ata16.js';
const run = promisify(execFile);

const SD_PATH = /^\/dev\/sd[a-z]{1,3}$/;
const SG_REG_TIMEOUT_MS = 15000, SG_DATA_TIMEOUT_MS = 20000;

// Default fd provider: a read-only open of the disk. The fd number is process-wide, so the worker can use it.
async function openSgDevice(devicePath) {
  const fh = await fsOpen(devicePath, 'r');
  return { fd: fh.fd, close: () => fh.close() };
}

function requireSd(devicePath) {
  if (!SD_PATH.test(devicePath)) throw new RangeError('SG_IO ATA reads need a /dev/sdX disk');
}

// sg_raw(8): "The exit status of sg_raw is 0 when it is successful. Otherwise see the sg3_utils(8) man page."
// The man page does not say what a CHECK CONDITION prints, and sense is shown unless -n is given. So success is
// not the exit code alone: any stderr text, a transfer that is not exactly the requested length, or a blank
// block (all zero or all FF) is refused.
export async function readLinuxAtaRead(devicePath, name, options, { execute = run, openFd = openSgDevice, runSgIo = runSgIoInWorker } = {}) {
  if (name === 'dco-identify') return readLinuxSgIoData(devicePath, name, options, { openFd, runSgIo });
  const { command, cdb } = satReadCdb(name, options);
  // A register-return read has no data: sg_raw would print nothing and pass the length check. Such names go to readLinuxAtaRegs.
  if (command.regs) throw new RangeError(`${name} is a register-return read: use readLinuxAtaRegs`);
  const args = linuxSgRawArgs(devicePath, cdb, command.dataLength); // throws unless /dev/sdX
  const res = await execute('/usr/bin/sg_raw', args, { encoding: 'buffer', timeout: 20000, maxBuffer: 1 << 20 });
  const stderr = String(res?.stderr ?? '').trim();
  if (stderr) throw new Error(`sg_raw reported: ${stderr.split('\n')[0].slice(0, 200)}`);
  const raw = Buffer.from(res?.stdout ?? '');
  if (raw.length !== command.dataLength) throw new RangeError(`ATA read ${name} returned ${raw.length} bytes`);
  const blank = blankBlock(raw);
  if (blank) throw new Error(`ATA read ${name} returned an all-${blank} block (no data)`);
  return { name, raw, source: 'sg_raw SAT ATA PASS-THROUGH (16), data-in' };
}

// Data-in over SG_IO (SAT protocol 4, PIO data-in, COUNT = 1 block). No CK_COND: the data is the answer.
// Checks: host and SCSI status zero, no residual, exact length, not a blank block.
async function readLinuxSgIoData(devicePath, name, options, { openFd, runSgIo }) {
  const spec = buildAtaRead(name, options); // allowlist and field checks first
  requireSd(devicePath);
  const cdb = buildAtaPassThrough16({ command: spec.command, feature: spec.feature, count: spec.count, lba: spec.lba, lba48: spec.lba48, device: spec.device, protocol: PROTOCOL.PIO_IN });
  const dev = await openFd(devicePath);
  let io;
  try { io = await runSgIo({ fd: dev.fd, cdb, direction: 'from-dev', dataLength: spec.dataLength, timeoutMs: SG_DATA_TIMEOUT_MS }); }
  finally { await dev.close(); }
  if (io.hostStatus !== 0) throw new Error(`${name}: SG_IO host_status 0x${io.hostStatus.toString(16)}`);
  if (io.status !== 0) throw new Error(`${name}: SCSI status 0x${io.status.toString(16).padStart(2, '0')}`);
  if (!io.residValid || io.resid !== 0) throw new Error(`${name}: short transfer (resid ${io.resid})`);
  const raw = Buffer.from(io.data);
  if (raw.length !== spec.dataLength) throw new RangeError(`ATA read ${name} returned ${raw.length} bytes`);
  const blank = blankBlock(raw);
  if (blank) throw new Error(`ATA read ${name} returned an all-${blank} block (no data)`);
  return { name, raw, source: 'Linux SG_IO SAT ATA PASS-THROUGH (16), PIO data-in' };
}

// Register-return reads (78h, 27h, F8h) over SG_IO: SAT non-data (protocol 3), CK_COND, so the device returns the
// ATA Status Return descriptor 09h in sense. Result: { name, cur, prev, source } with the same byte layout as the
// Windows register read (win-ata.js readWindowsAtaRegs), so ata-hidden.js decodes both the same way.
// Refused before the open and the send (RangeError): F8h, because a 28-bit status descriptor has no HOB for LBA 27:24,
// And a CDB without EXTEND for a 48-bit read (regsCdbGuard). Refused after the reply (RangeError): a
// descriptor that is not EXTEND, because it has no HOB for LBA 47:24. Not checked, never a guess.
// The refusals that can be decided before the send are made before the open and the SG_IO call. The
// non-EXTEND check reads EXTEND from the reply, so it stays after the send; before the send, the CDB must set EXTEND
// for every 48-bit register read (regsCdbGuard).
export function regsCdbGuard(spec, cdb) {
  if (!spec.lba48) throw new RangeError('28-bit register read (F8h) is refused: its status descriptor has no HOB for LBA 27:24; not sent');
  if ((cdb[1] & 0x01) !== 1) throw new RangeError(`${spec.name ?? 'register read'}: the CDB does not set EXTEND for a 48-bit command; not sent`);
}

export async function readLinuxAtaRegs(devicePath, name, { openFd = openSgDevice, runSgIo = runSgIoInWorker, timeoutMs = SG_REG_TIMEOUT_MS } = {}) {
  const spec = buildAtaRead(name); // refuses any name outside the allowlist
  if (!spec.regs) throw new RangeError(`${name} is not a register-return read`);
  requireSd(devicePath);
  // Building the CDB has no side effects; the guard refuses F8h here, before the open and the send.
  const cdb = buildAtaPassThrough16({ command: spec.command, feature: spec.feature, count: 0, lba: 0n, lba48: spec.lba48, device: spec.device, protocol: PROTOCOL.NON_DATA, ckCond: true });
  regsCdbGuard({ ...spec, name }, cdb);
  const dev = await openFd(devicePath);
  let io;
  try { io = await runSgIo({ fd: dev.fd, cdb, direction: 'none', dataLength: 0, timeoutMs }); }
  finally { await dev.close(); }
  if (io.hostStatus !== 0) throw new Error(`${name}: SG_IO host_status 0x${io.hostStatus.toString(16)}`);
  // CHECK CONDITION (02h) is the normal answer to CK_COND; GOOD (00h) with a descriptor is accepted too.
  if (io.status !== 0x02 && io.status !== 0x00) throw new Error(`${name}: SCSI status 0x${io.status.toString(16).padStart(2, '0')}`);
  const parsed = parseAtaStatusReturn(io.senseBytes);
  if (!parsed.ok) throw new Error(`${name}: no ATA status return (${parsed.reason})`);
  const reg = parsed.registers;
  // ERR 01h, DRQ 08h, DF 20h: the same refusal the Windows call makes before it returns registers.
  if (reg.status & 0x29) throw new Error(`${name}: ATA status 0x${reg.status.toString(16).padStart(2, '0')} error 0x${reg.error.toString(16).padStart(2, '0')}`);
  if (!reg.extend) throw new RangeError(`${name}: the status descriptor is not EXTEND, so there is no HOB for LBA 47:24; not checked`);
  // Re-pack into the Windows register layout: CurrentTaskFile low LBA, device, status; PreviousTaskFile = HOB LBA.
  const cur = Buffer.alloc(8), prev = Buffer.alloc(8), L = reg.lba;
  cur[0] = reg.error; cur[2] = Number(L & 0xffn); cur[3] = Number((L >> 8n) & 0xffn); cur[4] = Number((L >> 16n) & 0xffn);
  cur[5] = reg.device; cur[6] = reg.status;
  const H = L >> 24n;
  prev[2] = Number(H & 0xffn); prev[3] = Number((H >> 8n) & 0xffn); prev[4] = Number((H >> 16n) & 0xffn);
  return { name, cur, prev, source: 'Linux SG_IO SAT ATA PASS-THROUGH (16), CK_COND, ATA Status Return descriptor 09h' };
}

// Gate from sysfs (read only): the kernel's SAT layer shows vendor "ATA" for a libata disk.
export async function linuxSataGate(devicePath, { readFile }) {
  if (!SD_PATH.test(devicePath)) return { ok: false, reason: 'not a /dev/sdX disk' };
  const name = devicePath.slice('/dev/'.length);
  let vendor;
  try { vendor = String(await readFile(`/sys/block/${name}/device/vendor`, 'utf8')).trim(); }
  catch { return { ok: false, reason: 'sysfs vendor not readable' }; }
  return vendor === 'ATA' ? { ok: true } : { ok: false, reason: `sysfs vendor "${vendor}", not libata ATA` };
}
