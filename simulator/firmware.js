// A firmware-like state machine entirely in memory. It cannot issue commands.
export class SimulatedFirmware {
  #state = 'idle';
  #connected = true;
  #starts = 0;
  get starts() { return this.#starts; }
  start(preflight) {
    if (this.#state !== 'idle' || !this.#connected || preflight?.eligibleForSimulation !== true) throw new Error('Simulation start blocked');
    this.#state = 'running'; this.#starts++;
  }
  disconnect() { this.#connected = false; }
  reconnect() { this.#connected = true; }
  advance(outcome) {
    if (this.#state !== 'running' || !['completed', 'failed'].includes(outcome)) throw new Error('Invalid fixture outcome');
    this.#state = outcome;
  }
  observe() {
    if (!this.#connected) return { status: 'unknown', reason: 'disconnected' };
    return { status: this.#state, evidence: 'simulated status only' };
  }
}

export function reassessFirmware(firmware) {
  const observation = firmware.observe();
  if (observation.status === 'completed') return { status: 'unverified', observation };
  if (observation.status === 'failed') return { status: 'failed', observation };
  return { status: 'interrupted', observation };
}
