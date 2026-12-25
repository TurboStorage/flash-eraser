// In-memory ATA drive model for tests: the Security state machine (SEC1 to SEC6 with the attempt counter), the
// Sanitize state machine (SD0 to SD4), user data, transport faults and a power cycle. Register-level only: no
// SAT, no device handle, no subprocess. The commands are matched on their full key (command, feature, count,
// LBA, 48-bit flag) with keys written here, so the model does not share a table with the write definitions.
//
// Modelling choices where the standard leaves room (reported with the tests):
//   - ERASE PREPARE is cancelled by any command other than ERASE UNIT, IDENTIFY and media I/O included (7.35.2).
//   - SET PASSWORD sets the user password from SEC1 or SEC5 (ACS-4 7.37.5 lists only locked and frozen as aborts).
//   - A master password is set with identifier 1 and compared on request; at level Maximum it cannot unlock or
//     disable (4.21.4), and ERASE UNIT takes it at either level (4.21.8).
//   - ERASE PREPARE changes no state (ACS-4 4.21.11.9 c B keeps SEC5). It is refused only when frozen (Table 12).
//     ERASE UNIT is accepted in SEC4 and SEC5 with the user password, and returns the drive to SEC1.
//   - UNLOCK in SEC4 counts failures (4.21.9). UNLOCK in SEC5 completes with the right password and changes nothing;
//     a wrong one aborts without counting (Table 12 Unlocked column; 7.38.5 lists no SEC5 case).
//   - During a sanitize (SD2 to SD4) the security commands are refused except UNLOCK (ACS-4 4.19.6 h). SD2 refuses
//     every sanitize operation; SD3 and SD4 accept them.
//   - The attempt counter is decremented by UNLOCK failures only (ACS-4 4.21.9), starts at 5 per power-on,
//     and at 0 sets COUNT EXPIRED, which aborts UNLOCK and ERASE UNIT until a power cycle.
//   - Normal ERASE UNIT writes zeros; enhanced writes ones. Sanitize block erase and crypto scramble write a
//     non-marker pattern (0x00 and 0x5c); overwrite writes its 32-bit pattern. A failed sanitize changes no data.
//   - Sanitize is refused in SEC4 (locked), as the executors require. It is allowed in SEC1, SEC2, SEC5, SEC6.
//   - SANITIZE FREEZE LOCK and SECURITY FREEZE LOCK are methods here, not command keys. The write definitions
//     hold no freeze command, so a test reaches a freeze only through these methods.
//   - Feature codes for the sanitize freeze lock, (B4h/0020h), are from ACS-4 r14 7.32.6.
//   - Reads and writes abort in SEC4, SD2, SD3 and SD4 (ACS-4 4.19.6, 4.21).
//   - SANITIZE STATUS EXT with the CLEAR SANITIZE OPERATION FAILED bit set is refused (the executors never send it).

const SECTOR = 512;
const ERR_ABRT = 0x04;

const ABORT_STATUS = Object.freeze({ status: 0x51, error: ERR_ABRT });
const refuse = (reason) => ({ ok: true, ioctlOk: true, status: ABORT_STATUS.status, error: ABORT_STATUS.error, abort: true, reason });
const SUCCESS_STATUS = 0x50;

// Sanitize keys (command, feature, count, LBA, 48-bit). Overwrite takes its pattern from LBA 31:0.
const SANITIZE_KEYS = Object.freeze({
  0x0011: Object.freeze({ kind: 'crypto', count: 0, lba: 0x43727970n }),
  0x0012: Object.freeze({ kind: 'block', count: 0, lba: 0x426b4572n }),
  0x0014: Object.freeze({ kind: 'overwrite', count: 1, lbaHigh: 0x4f57n }),
});
const SECURITY_WRITES = new Set([0xf1, 0xf3, 0xf4, 0xf6]);
const SANITIZE_FREEZE_FEATURE = 0x0020;
const SANITIZE_ANTIFREEZE_FEATURE = 0x0040; // refused as a command key; no antifreeze state is modelled

export class AtaSim {
  #s;
  #data;
  // Sectors past the stored ones, of a drive that reports a larger size: zeros until written.
  #far = new Map();
  #farWiped = false;
  #reported;
  #fault = null;
  #identity;
  #sanitizeSteps;
  #sanitizeOutcome;

  constructor({
    sectors = 64, security = {}, sanitize = {}, sanitizeSteps = 3, sanitizeOutcome = 'ok', supported = { security: true, sanitize: true },
    serial = 'SIMSATA0001', reportedSectors = 0, eraseWord89 = 2, eraseWord90 = 4, sanitizeKeepsSecurity = false,
  } = {}) {
    if (!Number.isInteger(sectors) || sectors < 1) throw new RangeError('sectors must be a positive integer');
    if (sanitizeOutcome !== 'ok' && sanitizeOutcome !== 'fail') throw new RangeError('sanitizeOutcome is ok or fail');
    this.#sanitizeSteps = sanitizeSteps;
    this.#sanitizeOutcome = sanitizeOutcome;
    this.#s = {
      sectors,
      supportedSecurity: supported.security !== false,
      supportedSanitize: supported.sanitize !== false,
      enabled: security.enabled === true,
      locked: security.locked === true,
      frozen: security.frozen === true,
      countExpired: security.countExpired === true,
      tries: 5,
      userPassword: security.userPassword ?? null,
      prepared: false,
      sd: sanitize.state ?? 'SD0',
      completedOk: sanitize.completedOk === true,
      remaining: 0,
      kind: null,
      pattern: 0,
      level: security.level ?? 'high',
      masterPassword: security.masterPassword ?? 'FACTORYMASTER',
      erasesStarted: 0,
      selfTest: false,
    };
    this.#identity = Object.freeze({ serial, eraseWord89, eraseWord90, sanitizeKeepsSecurity });
    if (this.#s.enabled && !this.#s.userPassword) this.#s.userPassword = 'FIXTURE';
    if (this.#s.enabled && !this.#s.supportedSecurity) throw new RangeError('enabled requires supported security');
    if (this.#s.locked && !this.#s.enabled) throw new RangeError('locked requires enabled');
    if (this.#s.frozen && this.#s.locked) throw new RangeError('frozen and locked is not a defined state');
    this.#data = Buffer.alloc(sectors * SECTOR, 0x00);
    this.#reported = Math.max(sectors, reportedSectors);
  }

  // ---- observable state -----------------------------------------------------------------------

  securityState() {
    const s = this.#s;
    if (!s.supportedSecurity) return 'unsupported';
    if (!s.enabled) return s.frozen ? 'SEC2' : 'SEC1';
    if (s.locked) return 'SEC4';
    return s.frozen ? 'SEC6' : 'SEC5';
  }

  state() {
    const s = this.#s;
    return Object.freeze({ security: this.securityState(), sanitize: s.sd, completedOk: s.completedOk, tries: s.tries, countExpired: s.countExpired, sanitizeRemaining: s.remaining });
  }

  // IDENTIFY DEVICE block (512 bytes): word 59 (sanitize), 82/83/85/87 (security and 48-bit validity), 100-103
  // (accessible sectors), 128 (security status), 255 (integrity, A5h with the sum over the block zero).
  identify() {
    const s = this.#s;
    const b = Buffer.alloc(SECTOR, 0);
    const word = (w, v) => b.writeUInt16LE(v, w * 2);
    const text = (w, n, v) => { const t = v.padEnd(n * 2, ' '); for (let i = 0; i < n; i++) word(w + i, (t.charCodeAt(2 * i) << 8) | t.charCodeAt(2 * i + 1)); };
    text(10, 10, this.#identity.serial);
    text(23, 4, 'SIM1');
    text(27, 20, 'Simulated SATA SSD');
    word(59, s.supportedSanitize ? 0xf000 : 0x0000);
    if (s.supportedSecurity) {
      word(89, this.#identity.eraseWord89);
      word(90, this.#identity.eraseWord90);
      word(92, 0xfffe);
    }
    word(217, 0x0001);
    word(82, s.supportedSecurity ? 0x4002 : 0x4000);
    word(83, 0x4400);
    word(85, s.enabled ? 0x0002 : 0x0000);
    word(87, 0x4000);
    b.writeBigUInt64LE(BigInt(this.#reported), 100 * 2);
    word(128, this.#word128());
    b[510] = 0xa5;
    b[511] = 0;
    b[511] = (-b.reduce((n, x) => n + x, 0)) & 0xff;
    return b;
  }

  #word128() {
    const s = this.#s;
    if (!s.supportedSecurity) return 0;
    let w = 0x0001 | 0x0020;   // supported, enhanced erase supported, master capability High
    if (s.enabled) w |= 0x0002;
    if (s.locked) w |= 0x0004;
    if (s.frozen) w |= 0x0008;
    if (s.countExpired) w |= 0x0010;
    if (s.level === 'maximum') w |= 0x0100;
    return w;
  }

  // SMART READ DATA: 512 bytes with the self-test execution status in byte 363 and a valid checksum.
  smartData() {
    if (['SD2', 'SD3', 'SD4'].includes(this.#s.sd)) return this.#abort(`SMART READ DATA not accepted in ${this.#s.sd} (ACS-4 4.19.6)`);
    const b = Buffer.alloc(SECTOR, 0);
    b.writeUInt16LE(0x0010, 0);
    b[363] = this.#s.selfTest ? 0xf5 : 0x00;
    b[511] = (-b.reduce((n, x) => n + x, 0)) & 0xff;
    return this.#done({ data: b });
  }

  selfTest(running) { this.#s.selfTest = running === true; }

  // Puts the drive in the state an earlier failed sanitize leaves (SD3).
  failSanitize() { this.#s.sd = 'SD3'; this.#s.completedOk = false; }

  // How many erase actions have touched user data (complete or partial).
  erasesStarted() { return this.#s.erasesStarted; }

  // An ERASE UNIT that stopped part of the way: half of the data is gone and the password stays set.
  partialErase() {
    this.#data.fill(0x00, 0, this.#data.length / 2);
    this.#s.erasesStarted += 1;
    this.#s.prepared = false;
  }

  // ---- transport faults and events ----------------------------------------------------------

  // The next execute() call misbehaves. timeout: the IOCTL fails; reset: Status 50h with Error 01h (the host was
  // reset during the command). finish says whether the drive completed the command before the fault.
  injectFault({ kind, finish }) {
    if (kind !== 'timeout' && kind !== 'reset') throw new RangeError('fault kind is timeout or reset');
    if (typeof finish !== 'boolean') throw new RangeError('finish is true or false');
    this.#fault = Object.freeze({ kind, finish });
  }

  powerCycle() {
    const s = this.#s;
    s.frozen = false;
    s.tries = 5;
    s.countExpired = false;
    s.prepared = false;
    if (s.enabled) s.locked = true;
    if (s.sd === 'SD1') s.sd = 'SD0';
    if (s.sd === 'SD4') s.sd = 'SD0';
  }

  // SECURITY FREEZE LOCK (F5h). Refused when locked (the combination is not a defined state here).
  securityFreezeLock() {
    if (!this.#s.supportedSecurity || this.#s.locked) return refuse('security freeze refused');
    if (['SD2', 'SD3', 'SD4'].includes(this.#s.sd)) return refuse(`security freeze not accepted in ${this.#s.sd} (ACS-4 4.19.6)`);
    this.#s.frozen = true;
    return this.#done();
  }

  // SANITIZE FREEZE LOCK EXT (B4h/0020h): SD0 to SD1; refused in every other state but SD1 (no change).
  sanitizeFreezeLock() {
    if (!this.#s.supportedSanitize) return refuse('sanitize not supported');
    if (this.#s.sd === 'SD0' || this.#s.sd === 'SD1') { this.#s.sd = 'SD1'; return this.#done(); }
    return refuse(`freeze lock refused in ${this.#s.sd}`);
  }

  // ---- media I/O -------------------------------------------------------------------------------

  #mediaAllowed() {
    const s = this.#s;
    return !(this.securityState() === 'SEC4' || s.sd === 'SD2' || s.sd === 'SD3' || s.sd === 'SD4');
  }

  read(lba, count = 1) {
    this.#s.prepared = false;
    const r = this.#range(lba, count);
    if (r) return r;
    if (!this.#mediaAllowed()) return { ok: false, abort: true, reason: 'media access refused in this state', state: this.state() };
    const start = Number(lba) * SECTOR;
    const data = Buffer.alloc(count * SECTOR);
    this.#data.copy(data, 0, Math.min(start, this.#data.length), Math.min(start + data.length, this.#data.length));
    for (let i = 0; i < count; i++) {
      const at = Number(lba) + i, written = this.#far.get(at);
      if (written) written.copy(data, i * SECTOR);
      else if (at * SECTOR >= this.#data.length && !this.#farWiped) for (let k = 0; k < SECTOR; k += 4) data.writeUInt32LE((Math.imul((at % 0x1000000) * 128 + k / 4, 2654435761) ^ 0x5bd1e995) >>> 0, i * SECTOR + k);
    }
    return { ok: true, abort: false, data };
  }

  write(lba, buf) {
    this.#s.prepared = false;
    if (!Buffer.isBuffer(buf) || buf.length % SECTOR !== 0 || buf.length === 0) return { ok: false, abort: true, reason: 'write length is not whole sectors' };
    const r = this.#range(lba, buf.length / SECTOR);
    if (r) return r;
    if (!this.#mediaAllowed()) return { ok: false, abort: true, reason: 'media access refused in this state', state: this.state() };
    for (let i = 0; i < buf.length / SECTOR; i++) {
      const at = (Number(lba) + i) * SECTOR, one = buf.subarray(i * SECTOR, (i + 1) * SECTOR);
      if (at < this.#data.length) one.copy(this.#data, at); else this.#far.set(Number(lba) + i, Buffer.from(one));
    }
    return { ok: true, abort: false };
  }

  #range(lba, count) {
    if (!Number.isSafeInteger(Number(lba)) || lba < 0 || count < 1 || Number(lba) + count > this.#reported) return { ok: false, abort: true, reason: 'LBA out of range' };
    return null;
  }

  // The user data as the host reads it (every sector), for read-back in tests.
  dataSnapshot() { return Buffer.from(this.#data); }

  // Advances an in-progress sanitize by n steps. The last step applies the outcome.
  sanitizeTick(n = 1) {
    const s = this.#s;
    if (s.sd !== 'SD2') return;
    s.remaining = Math.max(0, s.remaining - n);
    if (s.remaining > 0) return;
    if (this.#sanitizeOutcome === 'ok') {
      this.#applySanitizeData();
      // Whether a sanitize clears a password is the drive's choice (ACS-4 4.19.5).
      if (!this.#identity.sanitizeKeepsSecurity) { s.enabled = false; s.locked = false; s.userPassword = null; }
      s.prepared = false;
      s.sd = 'SD4';
      s.completedOk = true;
      s.frozen = false;
    } else {
      s.sd = 'SD3';
    }
  }

  #applySanitizeData() {
    const s = this.#s;
    s.erasesStarted += 1;
    if (s.kind === 'overwrite') {
      const p = Buffer.alloc(4); p.writeUInt32LE(s.pattern >>> 0);
      for (let i = 0; i < this.#data.length; i++) this.#data[i] = p[i % 4];
    } else if (s.kind === 'block') this.#data.fill(0x00);
    else if (s.kind === 'crypto') this.#data.fill(0x5c);
    this.#far.clear(); this.#farWiped = true;
  }

  // ---- command execution -------------------------------------------------------------------------

  // regs: { command, feature, count, lba (BigInt), lba48 } as built by buildAtaWrite(name).
  // data: the 512-byte data-out block for PIO data-out commands, or null.
  // Returns { ok, status, error, data, abort, reason, possibleReset, ioctlOk }.
  // ok false means the transport failed (no registers); abort is the drive's own ABRT (status 51h, error 04h).
  execute(regs, data = null) {
    const fault = this.#fault;
    this.#fault = null;
    const snap = fault ? this.#snapshot() : null;
    const result = this.#dispatch(regs, data);
    if (!fault) return result;
    if (!fault.finish && snap) { this.#restore(snap); this.#s.prepared = false; }
    if (fault.kind === 'timeout') return { ok: false, ioctlOk: false, status: null, error: null, abort: false, reason: 'transport timeout' };
    return { ok: true, ioctlOk: true, status: SUCCESS_STATUS, error: 0x01, abort: false, possibleReset: true, reason: 'host reset during the command' };
  }

  #snapshot() {
    return { s: structuredClone(this.#s), data: Buffer.from(this.#data) };
  }

  #restore(snap) {
    this.#s = snap.s;
    this.#data = snap.data;
  }

  #abort(reason) { return refuse(reason); }
  #done(extra = {}) { return { ok: true, ioctlOk: true, status: SUCCESS_STATUS, error: 0, abort: false, ...extra }; }

  #dispatch(regs, data) {
    const s = this.#s;
    const wasPrepared = s.prepared;
    s.prepared = false;
    if (!regs || typeof regs !== 'object') return this.#abort('no register file');
    const cmd = regs.command, feat = regs.feature ?? 0, count = regs.count ?? 0, lba = BigInt(regs.lba ?? 0n);
    const lba48 = regs.lba48 === true;
    if (SECURITY_WRITES.has(cmd) && (s.sd === 'SD2' || s.sd === 'SD3' || s.sd === 'SD4')) return this.#abort(`security command not accepted in ${s.sd} (ACS-4 4.19.6)`);

    if (cmd === 0xec) return this.#done({ data: this.identify() });           // IDENTIFY DEVICE keeps prepared cleared
    if (cmd === 0xb4) return this.#sanitize(feat, count, lba, lba48);
    if (cmd === 0xf3) return this.#prepare(feat, count, lba, lba48);
    if (cmd === 0xf4) return this.#eraseUnit(feat, count, lba, lba48, data, wasPrepared);
    if (cmd === 0xf1) return this.#setPassword(feat, count, lba, lba48, data);
    if (cmd === 0xf2) return this.#unlock(feat, count, lba, lba48, data);
    if (cmd === 0xf6) return this.#disable(feat, count, lba, lba48, data);
    return this.#abort('command not modelled');
  }

  #sanitize(feat, count, lba, lba48) {
    const s = this.#s;
    if (!s.supportedSanitize || !lba48) return this.#abort('sanitize not supported or not 48-bit');
    if (feat === 0x0000) return this.#sanitizeStatus(count);
    if (feat === SANITIZE_FREEZE_FEATURE || feat === SANITIZE_ANTIFREEZE_FEATURE) return this.#abort('freeze lock is a method, not a command key');
    const key = SANITIZE_KEYS[feat];
    if (!key) return this.#abort('unknown sanitize feature');
    if (count !== key.count) return this.#abort('sanitize count does not match its key (overwrite count 0 is 16 passes, refused)');
    if (key.kind === 'overwrite') {
      if (lba >> 32n !== key.lbaHigh) return this.#abort('overwrite LBA signature 47:32 is wrong');
    } else if (lba !== key.lba) return this.#abort('sanitize LBA signature is wrong');
    if (this.securityState() === 'SEC4') return this.#abort('locked: sanitize refused');
    if (!['SD0', 'SD3', 'SD4'].includes(s.sd)) return this.#abort(`sanitize not accepted in ${s.sd}`);
    s.sd = 'SD2';
    s.completedOk = false;
    s.kind = key.kind;
    s.pattern = key.kind === 'overwrite' ? Number(lba & 0xffffffffn) : 0;
    s.remaining = this.#sanitizeSteps;
    if (this.#sanitizeSteps === 0) this.sanitizeTick(0);
    return this.#done();
  }

  #sanitizeStatus(count) {
    const s = this.#s;
    if (count & 0x0001) return this.#abort('CLEAR SANITIZE OPERATION FAILED is never sent by the write definitions');
    if (s.sd === 'SD3') return { ...this.#abort('last sanitize failed'), reason: 'SANITIZE DEVICE ERROR REASON 01h', returned: { count: 0, lba: 0x01n } };
    let c = 0;
    if (s.completedOk) c |= 0x8000;
    if (s.sd === 'SD2') c |= 0x4000;
    if (s.sd === 'SD1') c |= 0x2000;
    let lbaProgress = 0xffff;
    if (s.sd === 'SD2') {
      const done = this.#sanitizeSteps - s.remaining;
      lbaProgress = Math.min(0xfffe, Math.floor((done / this.#sanitizeSteps) * 0x10000));
    }
    const regs = { count: c, lba: BigInt(lbaProgress) };
    if (s.sd === 'SD4') s.sd = 'SD0';           // SD4 to SD0 on a status read (ACS-4 4.19.10.6)
    return this.#done({ returned: regs });
  }

  #prepare(feat, count, lba, lba48) {
    const s = this.#s;
    if (!s.supportedSecurity || feat !== 0 || count !== 0 || lba !== 0n || lba48) return this.#abort('ERASE PREPARE key mismatch');
    if (s.frozen) return this.#abort('frozen');
    const st = this.securityState();
    if (st === 'SEC2' || st === 'SEC6') return this.#abort(`ERASE PREPARE refused in ${st}`);
    s.prepared = true;
    return this.#done();
  }

  #controlAndPassword(data) {
    if (!Buffer.isBuffer(data) || data.length !== SECTOR) return null;
    const control = data.readUInt16LE(0);
    // The drive compares all 32 bytes; trailing zeros are the padding, so a zero inside the password counts.
    let end = 34;
    while (end > 2 && data[end - 1] === 0) end--;
    const raw = data.subarray(2, end);
    return { control, password: raw.toString('latin1') };
  }

  #setPassword(feat, count, lba, lba48, data) {
    const s = this.#s;
    if (!s.supportedSecurity || feat !== 0 || count !== 1 || lba !== 0n || lba48) return this.#abort('SET PASSWORD key mismatch');
    const blk = this.#controlAndPassword(data);
    if (!blk) return this.#abort('SET PASSWORD block is not 512 bytes');
    if (blk.control & 0xfefe) return this.#abort('SET PASSWORD reserved control bits');
    const st = this.securityState();
    if (st !== 'SEC1' && st !== 'SEC5') return this.#abort(`SET PASSWORD refused in ${st}`);
    if (blk.password.length === 0) return this.#abort('empty password');
    if (blk.control & 0x0001) { s.masterPassword = blk.password; return this.#done(); }
    s.level = blk.control & 0x0100 ? 'maximum' : 'high';
    s.userPassword = blk.password;
    s.enabled = true;
    s.locked = false;
    return this.#done();
  }

  #unlock(feat, count, lba, lba48, data) {
    const s = this.#s;
    if (!s.supportedSecurity || feat !== 0 || count !== 1 || lba !== 0n || lba48) return this.#abort('UNLOCK key mismatch');
    const blk = this.#controlAndPassword(data);
    if (!blk) return this.#abort('UNLOCK block is not 512 bytes');
    if (blk.control & 0xfffe) return this.#abort('UNLOCK reserved control bits');
    const master = (blk.control & 0x0001) !== 0;
    if (s.countExpired) return this.#abort('count expired');
    const st = this.securityState();
    if (st !== 'SEC4' && st !== 'SEC5') return this.#abort(`UNLOCK refused in ${st}`);
    if (master && s.level === 'maximum') return this.#abort('master password at level Maximum');
    const match = blk.password === (master ? s.masterPassword : s.userPassword);
    if (st === 'SEC5') return match ? this.#done() : this.#abort('wrong password');
    if (!match) {
      s.tries -= 1;
      if (s.tries === 0) s.countExpired = true;
      return this.#abort(`wrong password; ${s.tries} tries left`);
    }
    s.locked = false;
    return this.#done();
  }

  #disable(feat, count, lba, lba48, data) {
    const s = this.#s;
    if (!s.supportedSecurity || feat !== 0 || count !== 1 || lba !== 0n || lba48) return this.#abort('DISABLE PASSWORD key mismatch');
    const blk = this.#controlAndPassword(data);
    if (!blk) return this.#abort('DISABLE PASSWORD block is not 512 bytes');
    if (blk.control & 0xfffe) return this.#abort('DISABLE PASSWORD reserved control bits');
    const master = (blk.control & 0x0001) !== 0;
    if (this.securityState() !== 'SEC5') return this.#abort(`DISABLE PASSWORD refused in ${this.securityState()}`);
    if (master && s.level === 'maximum') return this.#abort('master password at level Maximum');
    if (blk.password !== (master ? s.masterPassword : s.userPassword)) return this.#abort('wrong password');
    s.enabled = false;
    s.userPassword = null;
    return this.#done();
  }

  #eraseUnit(feat, count, lba, lba48, data, wasPrepared) {
    const s = this.#s;
    if (!s.supportedSecurity || feat !== 0 || count !== 1 || lba !== 0n || lba48) return this.#abort('ERASE UNIT key mismatch');
    if (!wasPrepared) return this.#abort('ERASE UNIT not preceded by ERASE PREPARE');
    const blk = this.#controlAndPassword(data);
    if (!blk) return this.#abort('ERASE UNIT block is not 512 bytes');
    if (blk.control & 0xfff8) return this.#abort('ERASE UNIT reserved control bits');
    if (s.countExpired) return this.#abort('count expired');
    const st = this.securityState();
    if (st !== 'SEC4' && st !== 'SEC5') return this.#abort(`ERASE UNIT refused in ${st}`);
    if (blk.password !== ((blk.control & 0x0001) ? s.masterPassword : s.userPassword)) return this.#abort('wrong password');
    const enhanced = (blk.control & 0x0002) !== 0;
    this.#far.clear(); this.#farWiped = true;
    this.#data.fill(enhanced ? 0xff : 0x00);
    s.erasesStarted += 1;
    s.enabled = false;
    s.locked = false;
    s.userPassword = null;
    return this.#done();
  }
}
