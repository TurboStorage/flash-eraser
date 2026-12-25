// NVMe Device Self-test (admin opcode 14h; NVMe Base 2.4 section 5.2.6, Figures 177-178: CDW10 bits 3:0 STC, 1h short, 2h extended, Fh abort;
// NSID 0 controller only, FFFFFFFFh all namespaces). Log 06h is section 5.2.13.1.7 (Figure 218). A self-test reads and checks the drive's
// own media and electronics; it does not change user data. It runs in the background on
// the drive; progress and results come from log 06h (decoded in nvme-decode.js).
// Windows: StorNVMe accepts Device Self-test through IOCTL_STORAGE_PROTOCOL_COMMAND
// (Microsoft Learn "StorNVMe command set support"), administrator needed.
// Linux: nvme-cli `device-self-test`, root needed.
import { validateCommand } from './passthru.js';

export const SELF_TEST_CODES = Object.freeze({ short: 0x1, extended: 0x2, abort: 0xf });

export function selfTestCommand(kind, { allNamespaces = true } = {}) {
  const code = SELF_TEST_CODES[kind];
  if (!code) throw new RangeError('kind must be short, extended or abort');
  // NSID FFFFFFFFh tests the controller and every namespace; 0 tests the controller only.
  return validateCommand({ name: `nvme.self-test.${kind}`, opcode: 0x14, nsid: allNamespaces ? 0xffffffff : 0, cdw10: code, direction: 'none', dataLength: 0 });
}

// Decide whether a self-test may start, from Identify and the current self-test log.
export function selfTestReadiness({ identifyController, selfTestLog, sanitizeLog }) {
  const reasons = [];
  if (!identifyController) reasons.push('Identify Controller not read');
  else if (!identifyController.oacs?.deviceSelfTest) reasons.push('drive does not support Device Self-test (OACS bit 4)');
  if (selfTestLog && selfTestLog.current && selfTestLog.current !== 'none') reasons.push(`a ${selfTestLog.current} self-test is already running (${selfTestLog.currentPercent}%)`);
  if (sanitizeLog?.statusCode === 2) reasons.push('a sanitize is in progress');
  return { canStart: reasons.length === 0, reasons, extendedMinutes: identifyController?.selfTestMinutes ?? null };
}

// Human summary of the self-test log for the CLI.
export function describeSelfTestLog(log) {
  if (!log) return 'self-test log not read';
  const lines = [log.current === 'none' ? 'No self-test running.' : `Running: ${log.current}, ${log.currentPercent}% done.`];
  for (const r of (log.results || []).slice(0, 5)) lines.push(`  ${r.code}: ${r.result} at ${r.powerOnHours} power-on hours${r.failingLba ? `, failing LBA ${r.failingLba}` : ''}${r.segment ? `, segment ${r.segment}` : ''}`);
  return lines.join('\n');
}
