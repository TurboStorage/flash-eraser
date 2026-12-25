import { sameReportedIdentifier } from '../src/drives/identifiers.js';
// Simulation only. A successful evaluation is not permission to operate a real device.
const methods = new Set(['simulated-overwrite', 'simulated-sanitize']);
const text = value => typeof value === 'string' && value.trim().length > 0 && value.length <= 256;
const identityValid = d => d && text(d.serial) && text(d.model) && text(d.stableId) && Number.isSafeInteger(d.size) && d.size > 0;
const sameIdentity = (a, b) => ['serial', 'model', 'stableId', 'size'].every(k => a[k] === b[k]);

export function evaluatePreflight(plan, devices) {
  const reasons = [];
  if (!plan || !identityValid(plan.identity) || !text(plan.scope) || !methods.has(plan.method)) {
    return { eligibleForSimulation: false, reasons: ['invalid-plan'] };
  }
  if (!Array.isArray(devices)) return { eligibleForSimulation: false, reasons: ['inventory-unavailable'] };
  // Matching any identity component detects duplicate and conflicting identifiers.
  const matches = devices.filter(d => d && (sameReportedIdentifier(d.stableId, plan.identity.stableId) || sameReportedIdentifier(d.serial, plan.identity.serial)));
  if (matches.length !== 1) return { eligibleForSimulation: false, reasons: [matches.length ? 'ambiguous-identity' : 'device-missing'] };
  const target = matches[0];
  if (!identityValid(target) || !sameIdentity(plan.identity, target)) reasons.push('identity-changed');
  if (target.scope !== plan.scope) reasons.push('scope-changed-or-unknown');
  for (const key of ['system', 'boot', 'mounted', 'inUse', 'readOnly', 'shared', 'pagingActive', 'firmwareBusy', 'unaddressableRanges', 'scopeUncertain']) {
    if (target[key] !== false) reasons.push(`${key}-${target[key] === true ? 'blocked' : 'unknown'}`);
  }
  const capability = target.capabilities?.[plan.method];
  if (!capability || capability.state !== 'supported-accessible') reasons.push('method-not-confirmed');
  else if (capability.scope !== plan.scope) reasons.push('capability-scope-mismatch');
  if (plan.confirmation !== `${plan.identity.serial} ${plan.scope} ${plan.method}`) reasons.push('confirmation-mismatch');
  return { eligibleForSimulation: reasons.length === 0, reasons };
}
