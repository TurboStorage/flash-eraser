// A simulated SAS disk and the drive interface of scsi-sanitize-flow.js over it. The drive holds data, runs a
// sanitize in steps, keeps running it across a power cycle, can fail it, and answers with real CDB and sense bytes.
// While sanitizing and after a failure it takes what SBC-4 4.11.2 and 4.11.3 name (draft text): INQUIRY, REQUEST
// SENSE and, after a failure, SANITIZE; everything else is answered with 2/04/1B or 3/31/03. Resuming after a power
// cycle is what sg3_utils describes (the draft names resuming after a logical unit reset); dropsOnPowerLoss is the
// drive that does not. quietAfterFailure is a drive whose REQUEST SENSE shows nothing after a failure.
// Storage (job records) is a plain object that outlives an adapter, as files outlive the app.
import { createHash } from 'node:crypto';
import { scsiCommand } from '../src/scsi/scsi-commands.js';

const ORIGINALS = new Map();
const MARKER = Buffer.from('FLASH-ERASER-MARKER');
const KINDS = { 1: 'overwrite', 2: 'blockErase', 3: 'cryptoErase' };

export function senseBytes(format, key, asc, ascq, { progress = null, deferred = false } = {}) {
  if (format === 'descriptor') {
    const b = Buffer.alloc(progress === null ? 8 : 16);
    b.set([deferred ? 0x73 : 0x72, key, asc, ascq, 0, 0, 0, b.length - 8]);
    if (progress !== null) { b.set([0x02, 0x06, 0, 0, 0x80], 8); b.writeUInt16BE(progress, 13); }
    return b;
  }
  const b = Buffer.alloc(18);
  b[0] = deferred ? 0x71 : 0x70; b[2] = key; b[7] = 10; b[12] = asc; b[13] = ascq;
  if (progress !== null) { b[15] = 0x80; b.writeUInt16BE(progress, 16); }
  return b;
}

const reply = (extra = {}) => ({ issued: true, ok: true, status: 0, sense: null, data: null, ...extra });
export const LOST = Object.freeze({ issued: true, ok: false, status: null, sense: null, data: null });
export const NOT_SENT = Object.freeze({ issued: false, ok: false, status: null, sense: null, data: null });

export class ScsiSim {
  constructor({
    serial = 'SIMSAS0001', designator = '5000c500a1b2c3d4', blockLength = 512, blocks = 32768, sense = 'fixed',
    vendor = 'SIMVEND', deviceType = 0, actions = [1, 2, 3], rsoc = 'answers', mlu = 1, steps = 3,
    failNext = false, rotationRate = 1, readsAfter = 'zeros', dropsOnPowerLoss = false, quietAfterFailure = false, writeProtected = false,
  } = {}) {
    Object.assign(this, { rotationRate, serial, designator, blockLength, blocks, sense, vendor, deviceType, actions, rsoc, mlu, steps, failNext, readsAfter, dropsOnPowerLoss, quietAfterFailure, writeProtected });
    this.state = 'idle';            // 'idle' | 'running' | 'failed'
    this.running = null;            // { kind, done }
    this.attention = false;
    this.written = new Map();       // lba -> Buffer
    this.erased = null;             // the kind of the last sanitize that completed
    this.sanitizeCommands = 0;      // SANITIZE commands that reached the drive
    this.sanitizeStarts = 0;        // sanitize operations the drive began
    this.completed = 0;
    this.oldWritesAfterSanitize = 0; // writes of anything but a marker after a sanitize began
  }

  // The content of a block that was never written: never uniform, different for every address.
  original(lba) {
    const key = `${this.blockLength}/${lba}`;
    if (!ORIGINALS.has(key)) ORIGINALS.set(key, this.#make(lba));
    return Buffer.from(ORIGINALS.get(key));
  }

  #make(lba) {
    const b = Buffer.alloc(this.blockLength);
    let x = (Math.imul(lba + 1, 2654435761) ^ 0x5bd1e995) >>> 0;
    for (let i = 0; i + 4 <= b.length; i += 4) { x = (Math.imul(x, 1664525) + 1013904223) >>> 0; b.writeUInt32LE(x, i); }
    if (lba === 0) { b[510] = 0x55; b[511] = 0xaa; }
    if (lba === 1) b.write('EFI PART', 0, 'latin1');
    return b;
  }

  // What a read of the block returns now, or null where the drive has no data to give.
  content(lba) {
    if (this.written.has(lba)) return Buffer.from(this.written.get(lba));
    if (!this.erased) return this.original(lba);
    if (this.erased === 'cryptoErase') {
      const out = Buffer.alloc(this.blockLength);
      const seed = createHash('sha256').update(`${lba}`).digest();
      for (let i = 0; i < out.length; i++) out[i] = seed[i % seed.length];
      return out;
    }
    if (this.erased === 'blockErase' && this.readsAfter === 'no-data') return null;
    return Buffer.alloc(this.blockLength);
  }

  markersLeft() { return [...this.written.values()].filter((b) => b.subarray(0, MARKER.length).equals(MARKER)).length; }

  #check(key, asc, ascq, extra) { return reply({ status: 0x02, sense: senseBytes(this.sense, key, asc, ascq, extra) }); }
  #blocked() {
    if (this.state === 'running') return this.#check(0x02, 0x04, 0x1b, { progress: this.#progress() });
    if (this.state === 'failed') return this.#check(0x03, 0x31, 0x03);
    return null;
  }
  #progress() { return this.running ? Math.min(0xffff, Math.floor((this.running.done / this.steps) * 0x10000)) : null; }

  tick() {
    if (this.state !== 'running') return;
    if (++this.running.done < this.steps) return;
    if (this.failNext) { this.failNext = false; this.state = 'failed'; }
    else {
      this.state = 'idle';
      this.erased = this.running.kind;
      this.written.clear();
      this.completed++;
    }
    this.running = null;
  }

  // The sanitize goes on after power returns, unless the drive is one that drops it and is then as it was before
  // the command. A unit attention is pending.
  powerCycle() {
    this.attention = true;
    if (!this.dropsOnPowerLoss || this.state !== 'running') return;
    this.state = this.stateBefore;
    this.running = null;
  }

  inquiry() {
    const b = Buffer.alloc(96, 0x20);
    b.fill(0, 0, 8); b[0] = this.deviceType; b[4] = 91;
    b.write(this.vendor.padEnd(8).slice(0, 8), 8, 'latin1'); b.write('SIM SAS DISK    ', 16, 'latin1'); b.write('0001', 32, 'latin1');
    return reply({ data: b });
  }

  vpdSerial() {
    const s = Buffer.from(this.serial, 'latin1');
    return reply({ data: Buffer.concat([Buffer.from([this.deviceType, 0x80, 0, s.length]), s]) });
  }

  vpdDeviceId() {
    const d = [];
    // A target port designator first, as real drives list one: it differs between the two ports.
    d.push(Buffer.from([0x61, 0x93, 0, 8, 0x50, 0, 0xc5, 0, 0, 0, 0, 1]));
    if (this.designator) d.push(Buffer.concat([Buffer.from([0x01, 0x03, 0, this.designator.length / 2]), Buffer.from(this.designator, 'hex')]));
    const body = Buffer.concat(d);
    return reply({ data: Buffer.concat([Buffer.from([this.deviceType, 0x83, body.length >> 8, body.length & 0xff]), body]) });
  }

  readCapacity() {
    const no = this.#blocked();
    if (no) return no;
    const b = Buffer.alloc(32);
    b.writeBigUInt64BE(BigInt(this.blocks - 1), 0); b.writeUInt32BE(this.blockLength, 8);
    return reply({ data: b });
  }

  // VPD B1h. rotationRate 1: does not rotate.
  vpdCharacteristics() {
    const b = Buffer.alloc(64);
    b.set([this.deviceType, 0xb1, 0, 0x3c]);
    b.writeUInt16BE(this.rotationRate, 4);
    return reply({ data: b });
  }

  execute(cdb, dataOut = null) {
    const op = cdb[0];
    if (op === 0x12) {
      if (!(cdb[1] & 0x01)) return this.inquiry();
      if (cdb[2] === 0x80) return this.vpdSerial();
      if (cdb[2] === 0x83) return this.vpdDeviceId();
      if (cdb[2] === 0xb1) return this.vpdCharacteristics();
      return this.#check(0x05, 0x24, 0x00);
    }
    if (op === 0x9e && (cdb[1] & 0x1f) === 0x10) return this.readCapacity();
    if (op === 0x88) return this.read(Number(cdb.readBigUInt64BE(2)), cdb.readUInt32BE(10));
    if (op === 0x8a) {
      if (cdb.readUInt32BE(10) * this.blockLength !== dataOut?.length) return this.#check(0x05, 0x24, 0x00);
      return this.write(Number(cdb.readBigUInt64BE(2)), dataOut);
    }
    if (op === 0x91) return this.#blocked() ?? reply();
    if (op === 0x03) {
      let data;
      if (this.attention) { this.attention = false; data = senseBytes(this.sense, 0x06, 0x29, 0x00); }
      else if (this.state === 'running') data = senseBytes(this.sense, 0x02, 0x04, 0x1b, { progress: this.#progress() });
      else if (this.state === 'failed' && !this.quietAfterFailure) data = senseBytes(this.sense, 0x03, 0x31, 0x03);
      else data = senseBytes(this.sense, 0, 0, 0);
      return reply({ data });
    }
    if (op === 0x00) {
      if (this.attention) { this.attention = false; return this.#check(0x06, 0x29, 0x00); }
      return this.#blocked() ?? reply();
    }
    if (op === 0xa3) {
      const no = this.#blocked();
      if (no) return no;
      if (this.rsoc === 'rejects') return this.#check(0x05, 0x20, 0x00);
      const action = cdb.readUInt16BE(4);
      const yes = this.actions.includes(action);
      const b = Buffer.alloc(14);
      b[1] = (this.mlu << 5) | (yes ? 0x03 : 0x01); b.writeUInt16BE(10, 2); b[4] = 0x48; b[5] = action;
      return reply({ data: b });
    }
    if (op === 0x48) {
      this.sanitizeCommands++;
      if (this.attention) { this.attention = false; return this.#check(0x06, 0x29, 0x00); }
      if (this.state === 'running') return this.#check(0x02, 0x04, 0x1b);
      if (this.writeProtected) return this.#check(0x07, 0x27, 0x00);
      const action = cdb[1] & 0x1f;
      if (!this.actions.includes(action)) return this.#check(0x05, 0x24, 0x00);
      if (action === 1) {
        const n = dataOut?.length >= 4 ? dataOut.readUInt16BE(2) : 0;
        if (!n || n > this.blockLength || dataOut.length !== n + 4 || (dataOut[0] & 0x1f) === 0 || cdb.readUInt16BE(7) !== dataOut.length) return this.#check(0x05, 0x26, 0x00);
      } else if (dataOut?.length || cdb.readUInt16BE(7) !== 0) return this.#check(0x05, 0x24, 0x00);
      this.sanitizeStarts++;
      this.stateBefore = this.state;
      this.state = 'running';
      this.running = { kind: KINDS[action], done: 0 };
      return reply();
    }
    return this.#check(0x05, 0x20, 0x00);
  }

  read(lba, count) {
    const no = this.#blocked();
    if (no) return no;
    if (lba < 0 || lba + count > this.blocks) return this.#check(0x05, 0x21, 0x00);
    const parts = [];
    for (let i = 0; i < count; i++) {
      const c = this.content(lba + i);
      if (!c) return this.#check(0x03, 0x11, 0x15);
      parts.push(c);
    }
    return reply({ data: Buffer.concat(parts) });
  }

  write(lba, data) {
    const no = this.#blocked();
    if (no) return no;
    if (data.length % this.blockLength || lba < 0 || lba + data.length / this.blockLength > this.blocks) return this.#check(0x05, 0x24, 0x00);
    if (this.sanitizeStarts && !data.subarray(0, MARKER.length).equals(MARKER)) this.oldWritesAfterSanitize++;
    for (let i = 0; i * this.blockLength < data.length; i++) this.written.set(lba + i, Buffer.from(data.subarray(i * this.blockLength, (i + 1) * this.blockLength)));
    return reply();
  }
}

export const simStorage = () => ({ records: new Map() });

// host.offline is the operating system's state for the disk; the other host fields are what identify() reports.
// clock.ms advances only through wait(), and each wait moves a running sanitize on by one step.
export function createSimIo({ sim, storage, host = { offline: false }, clock = { ms: 0 } }) {
  const send = (name) => { const c = scsiCommand(name); return sim.execute(c.cdb, c.dataOut); };
  return {
    async identify() {
      return {
        inquiry: sim.inquiry(), serial: sim.vpdSerial(), deviceId: sim.vpdDeviceId(), capacity: sim.readCapacity(),
        host: structuredClone({ system: host.system === undefined ? false : host.system, inUse: host.inUse ?? [], paths: host.paths ?? [], otherUnits: host.otherUnits ?? [] }),
      };
    },
    async support(name) { return send(name); },
    async sanitize(name) { return send(name); },
    async progress() { return { requestSense: send('request-sense'), testUnitReady: send('test-unit-ready') }; },
    async readBlocks(lba, count) { return sim.read(lba, count); },
    async writeBlocks(lba, data) { return sim.write(lba, data); },
    async takeOffline() { if (host.cannotOffline) throw new Error(host.cannotOffline); host.offline = true; },
    async bringOnline() { host.offline = false; },
    async wait(ms) { clock.ms += ms; sim.tick(); },
    now: () => clock.ms,
    async record(request) {
      if (request.op === 'save') { storage.records.delete(request.record.jobId); storage.records.set(request.record.jobId, structuredClone(request.record)); return null; }
      const key = (d) => String(d).slice(String(d).indexOf('.') + 1).toUpperCase();
      if (request.op === 'list' && request.designators) return [...storage.records.values()].filter((r) => r.designator && request.designators.map(key).includes(key(r.designator))).map((r) => structuredClone(r));
      if (request.op === 'list') return [...storage.records.values()].filter((r) => r.serial === request.serial).sort((a, b) => a.createdAt.localeCompare(b.createdAt)).map((r) => structuredClone(r));
      throw new RangeError('unknown record request');
    },
  };
}
