import { sameReportedIdentifier } from '../drives/identifiers.js';
// Read-only policy assessment. This module cannot authorize an operation.
// All observations must come from an independently authenticated service before
// they can form part of a real interlock; that service does not exist yet.
const requiredFlags = ['system', 'boot', 'mounted', 'inUse', 'readOnly', 'shared', 'pagingActive', 'firmwareBusy', 'unaddressableRanges', 'scopeUncertain'];
const methods = new Set(['overwrite', 'ata-sanitize', 'nvme-sanitize', 'scsi-sanitize']);
const scopes = new Set(['device', 'controller', 'subsystem', 'namespace', 'lun']);
const text = x => typeof x === 'string' && x.trim().length > 0 && x.length <= 256;
const validIdentity = x => x && text(x.model) && text(x.serial) && text(x.stableId) && Number.isSafeInteger(x.size) && x.size > 0;
const sameIdentity = (a, b) => ['model', 'serial', 'stableId', 'size'].every(k => a[k] === b[k]);

export function assessOperationReadiness(request, inventory, { now = Date.now(), maxAgeMs = 30000 } = {}) {
  const reasons = [];
  if (!request || request.schemaVersion !== 1 || !validIdentity(request.identity) || !scopes.has(request.scope) || !methods.has(request.method)) {
    return { authorized: false, reasons: ['invalid-request'] };
  }
  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(maxAgeMs) || maxAgeMs < 0 || !inventory || !Array.isArray(inventory.devices)) {
    return { authorized: false, reasons: ['inventory-unavailable'] };
  }
  if (!Number.isSafeInteger(inventory.observedAt) || inventory.observedAt > now || now - inventory.observedAt > maxAgeMs) reasons.push('inventory-stale-or-invalid');
  const matches = inventory.devices.filter(d => d && (sameReportedIdentifier(d.stableId, request.identity.stableId) || sameReportedIdentifier(d.serial, request.identity.serial)));
  if (matches.length !== 1) reasons.push(matches.length ? 'ambiguous-identity' : 'device-missing');
  else {
    const target = matches[0];
    if (!validIdentity(target) || !sameIdentity(target, request.identity)) reasons.push('identity-changed');
    if (target.scope !== request.scope) reasons.push('scope-changed-or-unknown');
    for (const flag of requiredFlags) if (target[flag] !== false) reasons.push(`${flag}-${target[flag] === true ? 'blocked' : 'unknown'}`);
    if (Array.isArray(target.virtualMounts) && target.virtualMounts.some(m => m?.virtual)) reasons.push('virtual-mount-blocked');
    const capability = target.capabilities?.[request.method];
    if (!capability || capability.state !== 'supported-accessible') reasons.push('method-not-confirmed');
    else {
      if (capability.scope !== request.scope) reasons.push('capability-scope-mismatch');
      if (!text(capability.source) || !Number.isSafeInteger(capability.observedAt) || capability.observedAt > now || now - capability.observedAt > maxAgeMs) reasons.push('capability-stale-or-unattributed');
    }
  }
  if (request.confirmation !== `${request.identity.serial} ${request.scope} ${request.method}`) reasons.push('confirmation-mismatch');
  // This unconditional gate prevents the assessment from being used as a permit.
  reasons.push('authenticated-service-and-interlocks-not-implemented');
  return { authorized: false, reasons };
}
