// Deterministic, memory-only test fixture; never opens a block device.
export class SimulatedBlocks {
  #blocks = new Map();
  constructor(advertisedBlocks, physicalBlocks = advertisedBlocks) {
    if (!Number.isSafeInteger(advertisedBlocks) || !Number.isSafeInteger(physicalBlocks) || physicalBlocks < 1 || advertisedBlocks < physicalBlocks || advertisedBlocks > 100000) throw new RangeError('Invalid fixture size');
    this.advertisedBlocks = advertisedBlocks;
    this.physicalBlocks = physicalBlocks;
  }
  #address(lba) {
    if (!Number.isSafeInteger(lba) || lba < 0 || lba >= this.advertisedBlocks) throw new RangeError('Invalid fixture address');
    return lba % this.physicalBlocks;
  }
  write(lba, value) { this.#blocks.set(this.#address(lba), value); }
  read(lba) { return this.#blocks.get(this.#address(lba)); }
}

// Tests all writes before reads so later aliases can overwrite earlier patterns.
// This models mapping behavior only; it says nothing about physical media or caches.
export function inspectFixtureCapacity(device) {
  for (let lba = 0; lba < device.advertisedBlocks; lba++) device.write(lba, `fixture-block-${lba}`);
  const mismatches = [];
  for (let lba = 0; lba < device.advertisedBlocks; lba++) {
    if (device.read(lba) !== `fixture-block-${lba}`) mismatches.push(lba);
  }
  return { testedBlocks: device.advertisedBlocks, mismatches, status: mismatches.length ? 'mapping-inconsistent' : 'fixture-consistent' };
}

// A sparse fixture probe reports only the selected addresses. It cannot establish
// that untested positions are distinct, even if every selected pattern matches.
export function inspectSampledFixtureCapacity(advertisedBlocks, physicalBlocks, addresses) {
  const device = new SimulatedBlocks(advertisedBlocks, physicalBlocks);
  if (!Array.isArray(addresses) || addresses.length === 0 || addresses.length > advertisedBlocks ||
      new Set(addresses).size !== addresses.length ||
      !addresses.every(n => Number.isSafeInteger(n) && n >= 0 && n < advertisedBlocks)) throw new TypeError('Invalid fixture sample');
  for (const lba of addresses) device.write(lba, `fixture-block-${lba}`);
  const mismatches = addresses.filter(lba => device.read(lba) !== `fixture-block-${lba}`);
  return { sampledBlocks: addresses.length, untestedBlocks: advertisedBlocks - addresses.length, mismatches,
    status: mismatches.length ? 'mapping-inconsistent' : 'sample-consistent', simulated: true };
}
