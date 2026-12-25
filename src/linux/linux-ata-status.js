// Linux ATA status reads through SG_IO: SMART RETURN STATUS and CHECK POWER MODE, read-only,
// returning the ATA registers from the SAT ATA Status Return descriptor. The caller names the fd (the device is
// opened by the caller, read-only); this module opens no device and is not wired into any erase route yet.
// The ioctl runs through runSgIoInWorker (linux-sgio.js), so a blocking SG_IO never runs on the server thread runSgIo is injectable for tests.
import { buildStatusReadCdb, parseAtaStatusReturn } from '../ata/sat-ata16.js';
import { runSgIoInWorker } from './linux-sgio.js';

const DEFAULT_TIMEOUT_MS = 15000;
const DRIVER_SENSE = 0x08; // driver_status low nibble: DRIVER_SENSE, the normal driver answer to CHECK CONDITION

// Returns { name, outcome, scsiStatus, hostStatus, driverStatus, registers, reason }.
//   outcome 'registers': the 09h descriptor was complete and the host and driver reported no error (DRIVER_SENSE is fine).
//   outcome 'transport': a non-zero host_status, or a driver_status other than DRIVER_SENSE; the register return is not trusted.
//   outcome 'no-register-return': the kernel answered but no complete 09h descriptor came back (reason says why).
// An SG_IO failure rejects with SgIoError from the worker. A name outside STATUS_READS rejects before any call.
export async function readLinuxAtaStatus({ fd, name, timeoutMs = DEFAULT_TIMEOUT_MS, runSgIo = runSgIoInWorker }) {
  const cdb = buildStatusReadCdb(name);
  const io = await runSgIo({ fd, cdb, direction: 'none', dataLength: 0, timeoutMs });
  const parsed = parseAtaStatusReturn(io.senseBytes);
  const base = { name, scsiStatus: io.status, hostStatus: io.hostStatus, driverStatus: io.driverStatus };
  if (io.hostStatus !== 0) return { ...base, outcome: 'transport', registers: null, reason: `host_status 0x${io.hostStatus.toString(16)}` };
  const driverLow = io.driverStatus & 0x0f;
  if (driverLow !== 0 && driverLow !== DRIVER_SENSE) return { ...base, outcome: 'transport', registers: null, reason: `driver_status 0x${io.driverStatus.toString(16)}` };
  if (!parsed.ok) return { ...base, outcome: 'no-register-return', registers: null, reason: parsed.reason };
  return { ...base, outcome: 'registers', registers: parsed.registers, reason: null };
}
