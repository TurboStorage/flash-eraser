// Test-only lifecycle model. It cannot execute commands or issue certificates.
const transitions = Object.freeze({
  planned: ['confirmed', 'failed'],
  confirmed: ['running', 'failed'],
  running: ['completion-pending', 'failed', 'interrupted'],
  'completion-pending': ['verification-pending', 'failed', 'interrupted'],
  'verification-pending': ['validation-pending', 'failed', 'interrupted'],
  'validation-pending': ['unverified', 'failed', 'interrupted'],
  interrupted: ['reassessment-pending'],
  'reassessment-pending': ['completion-pending', 'failed', 'unverified'],
  failed: [], unverified: []
});

export class SimulatedJob {
  #state = 'planned';
  #events = [{ sequence: 0, state: 'planned', detail: 'Simulation created' }];
  get state() { return this.#state; }
  get events() { return structuredClone(this.#events); }
  static recover(events) {
    if (!Array.isArray(events) || events.length < 1 || events.length > 100 || events[0]?.sequence !== 0 || events[0]?.state !== 'planned') throw new TypeError('Invalid fixture history');
    for (let i = 1; i < events.length; i++) {
      if (events[i]?.sequence !== i || !transitions[events[i-1].state]?.includes(events[i].state)) throw new TypeError('Invalid fixture history');
    }
    const job = new SimulatedJob();
    // Reconstruct only the state; incoming details are untrusted and discarded.
    job.#events = events.map(({ sequence, state }) => ({ sequence, state, detail: 'Recovered simulated transition' }));
    job.#state = events.at(-1).state;
    if (['running', 'completion-pending', 'verification-pending', 'validation-pending'].includes(job.#state)) job.transition('interrupted');
    else if (job.#state === 'confirmed') job.transition('failed');
    else if (job.#state === 'reassessment-pending') job.transition('unverified');
    return job;
  }
  transition(next, evidence = {}) {
    if (!transitions[this.#state].includes(next)) throw new Error(`Invalid transition: ${this.#state} -> ${next}`);
    if (next === 'confirmed' && evidence.preflightEligible !== true) throw new Error('Simulated preflight required');
    if (this.#state === 'completion-pending' && next === 'verification-pending' && evidence.completionObserved !== true) throw new Error('Completion evidence required');
    if (this.#state === 'verification-pending' && next === 'validation-pending' && evidence.verificationPassed !== true) throw new Error('Verification evidence required');
    if (this.#state === 'reassessment-pending' && next === 'completion-pending' && evidence.deviceStatusObserved !== true) throw new Error('Reassessment evidence required');
    this.#state = next;
    this.#events.push({ sequence: this.#events.length, state: next, detail: 'Simulated transition' });
  }
}
