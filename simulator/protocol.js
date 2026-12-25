// Protocol-shaped fixtures only: no opcodes, paths, subprocesses or native I/O.
const actions = Object.freeze({ ata: ['sanitize', 'security-erase'], nvme: ['sanitize', 'format'], scsi: ['sanitize', 'format'] });
export class ProtocolFixture {
  #protocol; #action; #scope; #capability; #state = 'idle'; #online = true; #issued = 0;
  constructor({ protocol, action, scope, capability }) {
    if (!Object.hasOwn(actions, protocol) || !actions[protocol].includes(action) || typeof scope !== 'string' || !scope.trim() || scope.length > 256 ||
        !['supported-accessible', 'unsupported', 'inaccessible', 'unknown'].includes(capability)) throw new TypeError('Invalid protocol fixture');
    this.#protocol = protocol; this.#action = action; this.#scope = scope; this.#capability = capability;
  }
  issue({ protocol, action, scope, preflight }) {
    if (this.#state !== 'idle' || !this.#online || this.#capability !== 'supported-accessible' ||
        protocol !== this.#protocol || action !== this.#action || scope !== this.#scope || preflight?.eligibleForSimulation !== true) throw new Error('Fixture command blocked');
    this.#state = 'in-progress'; this.#issued++;
  }
  setOnline(online) { if (typeof online !== 'boolean') throw new TypeError('Invalid connection state'); this.#online = online; }
  advance(result) {
    if (this.#state !== 'in-progress' || !['completed', 'failed'].includes(result)) throw new Error('Invalid fixture transition');
    this.#state = result;
  }
  observe() {
    return { simulated: true, protocol: this.#protocol, action: this.#action, scope: this.#scope,
      status: this.#online ? this.#state : 'unknown', issued: this.#issued,
      assurance: 'unverified' };
  }
}
