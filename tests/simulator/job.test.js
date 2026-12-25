import test from 'node:test';
import assert from 'node:assert/strict';
import { SimulatedJob } from '../../simulator/job.js';

test('execution, completion, verification and validation remain distinct', () => {
  const job = new SimulatedJob();
  assert.throws(() => job.transition('confirmed'), /preflight/);
  job.transition('confirmed', { preflightEligible: true });
  job.transition('running');
  job.transition('completion-pending');
  assert.throws(() => job.transition('verification-pending'), /Completion/);
  job.transition('verification-pending', { completionObserved: true });
  assert.throws(() => job.transition('validation-pending'), /Verification/);
  job.transition('validation-pending', { verificationPassed: true });
  assert.throws(() => job.transition('completed'), /Invalid transition/);
  job.transition('unverified');
  assert.equal(job.state, 'unverified');
});

test('interrupted firmware-like work requires reassessment and is never replayed', () => {
  const job = new SimulatedJob();
  job.transition('confirmed', { preflightEligible: true });
  job.transition('running');
  job.transition('interrupted');
  assert.throws(() => job.transition('running'), /Invalid transition/);
  job.transition('reassessment-pending');
  assert.throws(() => job.transition('completion-pending'), /Reassessment/);
  job.transition('completion-pending', { deviceStatusObserved: true });
  assert.equal(job.state, 'completion-pending');
});

test('event snapshots cannot alter the job and invalid transitions leave it unchanged', () => {
  const job = new SimulatedJob();
  const events = job.events; events[0].state = 'completed'; events.push({});
  assert.equal(job.events.length, 1);
  assert.equal(job.events[0].state, 'planned');
  assert.throws(() => job.transition('unverified'), /Invalid transition/);
  assert.equal(job.state, 'planned');
});

test('restart never replays in-progress fixture work and requires reassessment', () => {
  const job = new SimulatedJob(); job.transition('confirmed', { preflightEligible: true }); job.transition('running');
  const recovered = SimulatedJob.recover(job.events);
  assert.equal(recovered.state, 'interrupted'); assert.throws(() => recovered.transition('running'), /Invalid/);
  recovered.transition('reassessment-pending'); assert.throws(() => recovered.transition('completion-pending'), /Reassessment/);
  assert.throws(() => SimulatedJob.recover([{sequence:0,state:'planned'},{sequence:1,state:'unverified'}]), /Invalid/);
});
