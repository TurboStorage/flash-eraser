// In-memory fixture. No filesystem, device handles, subprocesses or native commands.
export class SimulatedInventory {
  #devices;
  constructor(devices = []) { this.#devices = structuredClone(devices); }
  snapshot() { return structuredClone(this.#devices); }
  replace(devices) { this.#devices = structuredClone(devices); }
  disconnect(stableId) { this.#devices = this.#devices.filter(d => d.stableId !== stableId); }
}
