// Volatile-cache fixture, with no access to a filesystem or device.
export class CachedFixture {
  #persistent = new Map();
  #cache = new Map();
  #blocks;
  constructor(blocks) {
    if (!Number.isSafeInteger(blocks) || blocks < 1 || blocks > 10000) throw new RangeError('Invalid fixture size');
    this.#blocks = blocks;
  }
  #check(lba) { if (!Number.isSafeInteger(lba) || lba < 0 || lba >= this.#blocks) throw new RangeError('Invalid fixture address'); }
  write(lba, value) { this.#check(lba); this.#cache.set(lba, value); }
  read(lba) { this.#check(lba); return this.#cache.has(lba) ? this.#cache.get(lba) : this.#persistent.get(lba); }
  flush({ fail = false } = {}) {
    if (fail) return { status: 'failed', persisted: 0 };
    for (const [lba, value] of this.#cache) this.#persistent.set(lba, value);
    const persisted = this.#cache.size; this.#cache.clear(); return { status: 'completed', persisted };
  }
  powerLoss() { this.#cache.clear(); }
}
