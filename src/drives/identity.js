// Versioned observation, not a verified identity or permission to operate.
const fields = ['path','model','serial','reportedUniqueId','firmware','size'];
export function observeIdentity(device, observedAt) {
  if (!device || typeof device !== 'object' || typeof device.source !== 'string' || !device.source ||
      typeof observedAt !== 'string' || !Number.isFinite(Date.parse(observedAt))) throw new TypeError('Invalid identity observation');
  const values = {};
  for (const key of fields) {
    const value = device[key];
    const known = key === 'size' ? Number.isSafeInteger(value) && value > 0 : typeof value === 'string' && value.length > 0;
    values[key] = { state: known ? 'reported' : 'unknown', value: known ? value : null, source: device.source, observedAt };
  }
  return { schemaVersion:1, kind:'os-reported-identity', values,
    notice:'Reported identifiers are not authenticated and may be missing, cloned or changed.' };
}
