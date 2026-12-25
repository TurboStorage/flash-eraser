// Decoders for the read-only ATA log and SMART blocks. Pure functions over a supplied 512-byte buffer;
// they never open a device and never throw on hostile bytes (a wrong length gives a status, not an exception).
// Every decoded field keeps its raw bytes next to it; a value the drive marks not supported or not valid is null.
//
// Sources (facts only):
//   GPL Log Directory (log 00h): ACS-4 rev 14 clause 9.2 (Table 206). Device Statistics (log 04h) is not
//     decoded or read: ACS-4 r14 9.5 says reading it saves statistics to the drive (a state change).
//   SMART READ DATA / THRESHOLDS layout (30 entries of 12 bytes from offset 2; offline status 362; self-test
//     status 363; checksum 511): smartmontools atacmds.h, as recorded in the SATA design section 1.2.
//     SMART is not in ACS-4 r14 (obsolete there), so no ACS clause is cited for it. Attribute names are not
//     given here on purpose: vendor-specific, and no name table is sourced.

const BLOCK = 512;

function checksumOk(buf) {
  return buf.reduce((sum, x) => (sum + x) & 0xff, 0) === 0;
}

// Little-endian 48-bit raw value of an attribute (6 bytes), as BigInt.
function raw48(buf, off) {
  return buf.readUIntLE(off, 6);
}

// SMART READ DATA: returns every non-zero attribute id with flags, current, worst and raw.
export function decodeSmartValues(buf) {
  if (!Buffer.isBuffer(buf) || buf.length !== BLOCK) return { status: 'invalid-length', raw: null };
  const attributes = [];
  for (let i = 0; i < 30; i++) {
    const off = 2 + i * 12;
    const id = buf[off];
    if (id === 0) continue; // unused slot
    attributes.push({
      id,
      flags: buf.readUInt16LE(off + 1),
      prefailure: Boolean(buf[off + 1] & 0x01),
      current: buf[off + 3],
      worst: buf[off + 4],
      raw: raw48(buf, off + 5),
      rawHex: buf.subarray(off + 5, off + 11).toString('hex'),
      rawBytes: buf.subarray(off, off + 12).toString('hex'),
    });
  }
  const selfTestNibble = (buf[363] >> 4) & 0x0f;
  return {
    status: 'reported',
    revision: buf.readUInt16LE(0),
    attributes,
    offlineStatus: { raw: buf[362] },
    selfTest: { raw: buf[363], statusNibble: selfTestNibble, inProgress: selfTestNibble === 0x0f },
    checksum: checksumOk(buf) ? 'ok' : 'bad',
    raw: buf.toString('hex'),
  };
}

// SMART READ THRESHOLDS: id -> threshold, same entry layout (id, threshold, 10 reserved bytes).
export function decodeSmartThresholds(buf) {
  if (!Buffer.isBuffer(buf) || buf.length !== BLOCK) return { status: 'invalid-length', raw: null };
  const thresholds = [];
  for (let i = 0; i < 30; i++) {
    const off = 2 + i * 12;
    const id = buf[off];
    if (id === 0) continue;
    thresholds.push({ id, threshold: buf[off + 1] });
  }
  return { status: 'reported', revision: buf.readUInt16LE(0), thresholds, checksum: checksumOk(buf) ? 'ok' : 'bad', raw: buf.toString('hex') };
}

// GPL Log Directory (log 00h). Word 0 is the version (shall be 0001h); word n is the page count of log n.
export function decodeGplDirectory(buf) {
  if (!Buffer.isBuffer(buf) || buf.length !== BLOCK) return { status: 'invalid-length', raw: null };
  const version = buf.readUInt16LE(0);
  const logs = {};
  for (let n = 1; n <= 255; n++) {
    const pages = buf.readUInt16LE(n * 2);
    if (pages > 0) logs[n] = pages;
  }
  return { status: version === 0x0001 ? 'reported' : 'unknown-version', version, logs, raw: buf.toString('hex') };
}

