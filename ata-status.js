// Classifies one ATA command step from what the transport returned: not-sent, sent, refused or unknown.
// Pure: no device, no IOCTL. The PowerShell mirror (ATA_RESULT_PS) gives the same codes for the same rows.
//
// Observation: { issued, ioctlOk, returnComplete, status, error, refusedBySystem? }
//   issued          true once the IOCTL or ioctl call was about to be made (set just before the call)
//   ioctlOk         the transport reported success (Windows DeviceIoControl; Linux host and driver status clear)
//   returnComplete  the output task file or the ATA Status Return descriptor came back whole
//   status, error   the returned Status and Error registers, integers 0 to 255
//   refusedBySystem the call failed with an error by which the system rejects a request without sending it
// Evidence: { nothingChanged } from the caller. Only the caller can say the drive was unchanged (IDENTIFY word
// 128 equal to its reading before the step, and the markers read back as written). The command result alone
// never gives "refused".
//
// Result: { state: 'not-sent' | 'sent' | 'refused' | 'unknown', possibleReset, reason }.
// possibleReset is true for Status 50h with Error 01h (the host was reset during the command, ATA Security
// Erase): the state is unknown until the caller reads IDENTIFY word 128 afterwards.
//
// Where this is stricter than the plain reading of the table (each one is a case the table does not settle):
//   - success needs DRDY (bit 6) as well, so Status 00h is unknown, not sent;
//   - abort needs DRDY, and Error exactly 04h (ABRT): any other error bit (ICRC, UNC, IDNF, TK0NF, AMNF) is unknown;
//   - abort with DF, DRQ or BSY set is unknown;
//   - a success status with Error other than 00h (or 01h with Status 50h) is unknown;
//   - not-sent needs issued false and ioctlOk false together; any missing or contradictory field is unknown;
//   - a transport failure is unknown even with the nothing-changed evidence, except one marked refusedBySystem,
//     which with that evidence is refused.
// Linux: a CHECK CONDITION SCSI status is normal with CK_COND set, so SCSI status is not read here.

export const ATA_STATES = Object.freeze(['not-sent', 'refused', 'sent', 'unknown']);

const BIT = Object.freeze({ err: 0x01, drq: 0x08, df: 0x20, drdy: 0x40, bsy: 0x80, abrt: 0x04 });
const isByte = (v) => Number.isInteger(v) && v >= 0 && v <= 255;

const out = (state, reason, possibleReset = false) => Object.freeze({ state, possibleReset, reason });
const unknown = (reason) => out('unknown', reason);

export function classifyAtaResult(obs, evidence) {
  const o = obs && typeof obs === 'object' ? obs : {};
  const nothingChanged = evidence !== null && typeof evidence === 'object' && evidence.nothingChanged === true;
  if (o.issued === false) return o.ioctlOk === false ? out('not-sent', 'the command was not issued') : unknown('issued is false but ioctlOk is not false');
  if (o.issued !== true) return unknown('issued is missing or not a boolean');
  if (o.ioctlOk === false) {
    return o.refusedBySystem === true && nothingChanged ? out('refused', 'rejected by the system; nothing changed (caller evidence)')
      : unknown('transport failure: the command was issued and its result is not known');
  }
  if (o.ioctlOk !== true) return unknown('ioctlOk is missing or not a boolean');
  if (o.returnComplete !== true) return unknown('return registers are missing or incomplete');
  const s = o.status, e = o.error;
  if (!isByte(s) || !isByte(e)) return unknown('status or error register is missing or not a byte');
  const drdy = (s & BIT.drdy) !== 0, df = (s & BIT.df) !== 0, drq = (s & BIT.drq) !== 0, bsy = (s & BIT.bsy) !== 0, err = (s & BIT.err) !== 0;
  if (bsy || df || drq) return unknown('device still busy, a drive fault, or data requested');
  if (err) {
    if (e === BIT.abrt && drdy) {
      return nothingChanged ? out('refused', 'aborted by the drive; nothing changed (caller evidence)') : unknown('aborted by the drive; nothing-changed evidence absent');
    }
    return unknown('error bit set without a plain abort');
  }
  if (!drdy) return unknown('DRDY clear on a status without error');
  if (e === 0) return out('sent', 'completed without error');
  if (e === 0x01 && s === 0x50) return out('unknown', 'Status 50h with Error 01h: the host may have been reset during the command', true);
  return unknown('error register not zero on a clean status');
}

// The code a row is compared with: possible-reset is kept apart from unknown.
export function resultCode(result) {
  return result.possibleReset ? 'possible-reset' : result.state;
}

// Windows: the IOCTL result plus the output task file (CurrentTaskFile: [0] Error, [6] Status). A short or
// missing task file is incomplete.
export function observationFromWindows({ issued, ioctlOk, currentTaskFile }) {
  const tf = currentTaskFile;
  const complete = tf !== null && tf !== undefined && typeof tf.length === 'number' && tf.length === 8 && Array.from(tf).every(isByte);
  return Object.freeze({
    issued, ioctlOk, returnComplete: complete === true && ioctlOk === true,
    status: complete ? tf[6] : null, error: complete ? tf[0] : null,
  });
}

// Linux: the SG_IO result with the ATA Status Return registers (from parseAtaStatusReturn). A host status other
// than 0, or a driver status whose low nibble is not 0 or DRIVER_SENSE (08h), is a transport failure.
export function observationFromSgIo({ issued, hostStatus, driverStatus, registers }) {
  const ok = issued === true && hostStatus === 0 && Number.isInteger(driverStatus) && ((driverStatus & 0x0f) === 0 || (driverStatus & 0x0f) === 0x08);
  const regs = registers && typeof registers === 'object' ? registers : null;
  return Object.freeze({
    issued, ioctlOk: ok, returnComplete: ok && regs !== null && isByte(regs.status) && isByte(regs.error),
    status: regs ? regs.status : null, error: regs ? regs.error : null,
  });
}

// The PowerShell mirror. Parameters are untyped and each type is checked in the body, so $null and strings are
// refused rather than coerced to 0 or False. Returns the same code as resultCode.
export const ATA_RESULT_PS = `function Test-AtaByte($v) {
  $integral = (($v -is [byte]) -or ($v -is [sbyte]) -or ($v -is [int16]) -or ($v -is [uint16]) -or ($v -is [int]) -or ($v -is [uint32]) -or ($v -is [int64]) -or ($v -is [uint64]))
  if (-not $integral) { return $false }
  try { $i = [int64]$v } catch { return $false }
  return (($i -ge 0) -and ($i -le 255))
}
function Get-AtaResultState($issued, $ioctlOk, $status, $errorReg, $returnComplete, $nothingChanged, $refusedBySystem) {
  if (-not ($issued -is [bool])) { return 'unknown' }
  if (-not $issued) { if (($ioctlOk -is [bool]) -and (-not $ioctlOk)) { return 'not-sent' }; return 'unknown' }
  if (-not ($ioctlOk -is [bool])) { return 'unknown' }
  if (-not $ioctlOk) {
    if (($refusedBySystem -is [bool]) -and $refusedBySystem -and ($nothingChanged -is [bool]) -and $nothingChanged) { return 'refused' }
    return 'unknown'
  }
  if (-not ($returnComplete -is [bool])) { return 'unknown' }
  if (-not $returnComplete) { return 'unknown' }
  if ((-not (Test-AtaByte $status)) -or (-not (Test-AtaByte $errorReg))) { return 'unknown' }
  $drdy = (($status -band 0x40) -ne 0)
  $df = (($status -band 0x20) -ne 0)
  $drq = (($status -band 0x08) -ne 0)
  $bsy = (($status -band 0x80) -ne 0)
  $err = (($status -band 0x01) -ne 0)
  if ($bsy -or $df -or $drq) { return 'unknown' }
  if ($err) {
    if (($errorReg -eq 0x04) -and $drdy) {
      if (($nothingChanged -is [bool]) -and $nothingChanged) { return 'refused' }
      return 'unknown'
    }
    return 'unknown'
  }
  if (-not $drdy) { return 'unknown' }
  if ($errorReg -eq 0) { return 'sent' }
  if (($errorReg -eq 1) -and ($status -eq 0x50)) { return 'possible-reset' }
  return 'unknown'
}`;

const row = (want, obs, evidence = undefined) => Object.freeze({ want, obs: Object.freeze({ ...obs }), evidence: evidence === undefined ? undefined : Object.freeze({ ...evidence }) });
const DONE = { issued: true, ioctlOk: true, returnComplete: true };
const NOT = { issued: false, ioctlOk: false };
const REFUSE = { nothingChanged: true };
const SYSTEM = { issued: true, ioctlOk: false, returnComplete: false, status: null, error: null, refusedBySystem: true };

// The shared table. A row with no evidence is evaluated without the caller's nothing-changed evidence.
export const ATA_RESULT_ROWS = Object.freeze([
  row('not-sent', NOT),
  row('not-sent', { ...NOT, returnComplete: false, status: 0x51, error: 0x04 }, REFUSE),
  row('not-sent', { ...NOT, status: null, error: null }),
  row('unknown', { issued: false, ioctlOk: true, returnComplete: true, status: 0x50, error: 0 }),
  row('unknown', { ioctlOk: true, returnComplete: true, status: 0x50, error: 0 }),
  row('unknown', { issued: true, ioctlOk: false, returnComplete: false, status: 0x51, error: 0x04 }, REFUSE),
  row('unknown', { issued: true, returnComplete: true, status: 0x50, error: 0 }),
  row('unknown', { issued: true, ioctlOk: true, returnComplete: false, status: 0x50, error: 0 }),
  row('unknown', { issued: true, ioctlOk: true, status: 0x50, error: 0 }),
  row('unknown', { ...DONE, status: null, error: 0 }),
  row('unknown', { ...DONE, status: 0x50, error: null }),
  row('unknown', { ...DONE, status: 256, error: 0 }),
  row('unknown', { ...DONE, status: 0x50, error: 0x100 }),
  row('unknown', { ...DONE, status: '80', error: 0 }),
  row('sent', { ...DONE, status: 0x50, error: 0x00 }),
  row('sent', { ...DONE, status: 0x40, error: 0x00 }),
  row('sent', { ...DONE, status: 0x50, error: 0x00 }, REFUSE),
  row('unknown', { ...DONE, status: 0x00, error: 0x00 }),
  row('unknown', { ...DONE, status: 0x10, error: 0x00 }),
  row('unknown', { ...DONE, status: 0xff, error: 0xff }),
  row('unknown', { ...DONE, status: 0x7f, error: 0xff }, REFUSE),
  row('possible-reset', { ...DONE, status: 0x50, error: 0x01 }),
  row('possible-reset', { ...DONE, status: 0x50, error: 0x01 }, REFUSE),
  row('unknown', { ...DONE, status: 0x40, error: 0x01 }),
  row('unknown', { ...DONE, status: 0x50, error: 0x04 }),
  row('unknown', { ...DONE, status: 0x50, error: 0x02 }),
  row('refused', { ...DONE, status: 0x51, error: 0x04 }, REFUSE),
  row('refused', { ...DONE, status: 0x41, error: 0x04 }, REFUSE),
  row('unknown', { ...DONE, status: 0x51, error: 0x04 }, { nothingChanged: false }),
  row('unknown', { ...DONE, status: 0x51, error: 0x04 }),
  row('unknown', { ...DONE, status: 0x51, error: 0x04 }, { nothingChanged: 'true' }),
  row('unknown', { ...DONE, status: 0x51, error: 0x84 }, REFUSE),
  row('unknown', { ...DONE, status: 0x51, error: 0x06 }, REFUSE),
  row('unknown', { ...DONE, status: 0x51, error: 0x0c }, REFUSE),
  row('unknown', { ...DONE, status: 0x51, error: 0x10 }, REFUSE),
  row('unknown', { ...DONE, status: 0x51, error: 0x40 }, REFUSE),
  row('unknown', { ...DONE, status: 0x51, error: 0x80 }, REFUSE),
  row('unknown', { ...DONE, status: 0x71, error: 0x04 }, REFUSE),
  row('unknown', { ...DONE, status: 0x59, error: 0x04 }, REFUSE),
  row('unknown', { ...DONE, status: 0xd1, error: 0x04 }, REFUSE),
  row('unknown', { ...DONE, status: 0x11, error: 0x04 }, REFUSE),
  row('unknown', { ...DONE, status: 0x01, error: 0x04 }, REFUSE),
  row('unknown', { ...DONE, status: 0x41, error: 0x00 }, REFUSE),
  row('unknown', { issued: true, ioctlOk: false, returnComplete: true, status: 0x51, error: 0x04 }, REFUSE),
  row('unknown', { issued: true, ioctlOk: true, returnComplete: false, status: 0x51, error: 0x04 }, REFUSE),
  row('unknown', { ...DONE, status: 0x00, error: 0x04 }, REFUSE),
  row('unknown', { ...DONE, status: 0xc0, error: 0x00 }),
  row('refused', SYSTEM, REFUSE),
  row('unknown', SYSTEM),
  row('unknown', SYSTEM, { nothingChanged: false }),
  row('unknown', { ...SYSTEM, refusedBySystem: 'true' }, REFUSE),
  row('unknown', { ...SYSTEM, ioctlOk: true }, REFUSE),
  row('not-sent', { ...SYSTEM, issued: false }, REFUSE),
]);
