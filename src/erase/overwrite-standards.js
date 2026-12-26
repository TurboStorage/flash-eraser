// Overwrite standards: the pass sequences of well-known government, military and published
// overwrite methods. Each pass is either a per-run pseudo-random stream ({ random: true }) or a
// repeating byte pattern ({ bytes: [..] }, repeated from the first byte of the disk). The last pass
// is read back and checked (sampled or full).
//
// Assurance: every one of these is NIST SP 800-88 "Clear". An overwrite only reaches the logical
// blocks the drive exposes; on flash drives it never reaches over-provisioned, retired or remapped
// cells, so more passes add wear and time, not assurance. Several of these standards were written for
// magnetic disks and have since been withdrawn or replaced (noted per entry).

const R = { random: true };
const B = (...bytes) => ({ bytes });
const dod3 = [B(0x00), B(0xff), R];

// A name says what is written, never a class: it appears in results and certificates of drives that got none.
export const STANDARDS = Object.freeze([
  { id: 'nist-800-88-clear', name: 'NIST SP 800-88 (1 pass, random)', origin: 'USA, NIST SP 800-88 Rev. 1/Rev. 2', passes: [R],
    note: 'The current US guideline. It asks for one pass on flash and modern disks.' },
  { id: 'zeros', name: 'Single pass of zeros', origin: 'common practice (also HMG IS5 Baseline)', passes: [B(0x00)],
    note: 'Leaves the drive reading as zeros. As good as one random pass.' },
  { id: 'hmg-is5-baseline', name: 'HMG IS5 Baseline (1 pass, zeros)', origin: 'UK, HMG Infosec Standard 5 (withdrawn; NCSC now points to vendor sanitisation and NIST-style guidance)', passes: [B(0x00)] },
  { id: 'hmg-is5-enhanced', name: 'HMG IS5 Enhanced (3 passes)', origin: 'UK, HMG Infosec Standard 5 (withdrawn)', passes: dod3,
    note: 'Zeros, ones, random; last pass verified.' },
  { id: 'dod-5220-22-m', name: 'US DoD 5220.22-M (3 passes)', origin: 'USA, DoD 5220.22-M (NISPOM; replaced by 32 CFR Part 117 in 2021)', passes: dod3,
    note: 'A character, its complement, then random; last pass verified. No longer the current DoD rule.' },
  { id: 'dod-5220-22-m-ece', name: 'US DoD 5220.22-M ECE (7 passes)', origin: 'USA, DoD 5220.22-M extended (E, C, E)', passes: [...dod3, R, ...dod3],
    note: 'The 3-pass method, one random pass, then the 3-pass method again.' },
  { id: 'afssi-5020', name: 'US Air Force AFSSI 5020 (3 passes)', origin: 'USA, Air Force System Security Instruction 5020 (superseded)', passes: dod3 },
  { id: 'rcmp-tssit-ops-ii', name: 'RCMP TSSIT OPS-II (7 passes)', origin: 'Canada, RCMP Technical Security Standard OPS-II (replaced by CSE ITSP.40.006)', passes: [B(0x00), B(0xff), B(0x00), B(0xff), B(0x00), B(0xff), R] },
  { id: 'bsi-vsitr', name: 'German BSI VSITR (7 passes)', origin: 'Germany, BSI VSITR (withdrawn)', passes: [B(0x00), B(0xff), B(0x00), B(0xff), B(0x00), B(0xff), B(0xaa)] },
  { id: 'schneier', name: 'Bruce Schneier (7 passes)', origin: 'Applied Cryptography (1996)', passes: [B(0xff), B(0x00), R, R, R, R, R] },
  { id: 'gutmann', name: 'Peter Gutmann (35 passes)', origin: 'Gutmann, "Secure Deletion of Data from Magnetic and Solid-State Memory" (1996)', passes: [
    R, R, R, R,
    B(0x55), B(0xaa), B(0x92, 0x49, 0x24), B(0x49, 0x24, 0x92), B(0x24, 0x92, 0x49),
    ...[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff].map((v) => B(v)),
    B(0x92, 0x49, 0x24), B(0x49, 0x24, 0x92), B(0x24, 0x92, 0x49), B(0x6d, 0xb6, 0xdb), B(0xb6, 0xdb, 0x6d), B(0xdb, 0x6d, 0xb6),
    R, R, R, R],
    note: 'Written for 1990s magnetic encodings; Gutmann himself calls it pointless for modern drives.' },
].map((s) => Object.freeze({ ...s, passes: Object.freeze(s.passes) })));

export const DEFAULT_STANDARD = 'nist-800-88-clear';
export const getStandard = (id) => STANDARDS.find((s) => s.id === (id ?? DEFAULT_STANDARD)) ?? null;

export function describePass(p) {
  return p.random ? 'random' : p.bytes.map((v) => `0x${v.toString(16).padStart(2, '0').toUpperCase()}`).join(' ');
}

// What the UI and planner show: name, pass count, pass list, wear and a time estimate.
export function standardSummary(s, { sizeBytes = null, mbPerSecond = null } = {}) {
  const passes = s.passes.length;
  const hours = sizeBytes && mbPerSecond ? (sizeBytes * passes) / (mbPerSecond * 1e6) / 3600 : null;
  return { id: s.id, name: s.name, origin: s.origin, passes, sequence: s.passes.map(describePass), note: s.note ?? null,
    wearDriveWrites: passes, estimatedHours: hours == null ? null : Math.round(hours * 10) / 10 };
}
