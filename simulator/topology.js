// Graph safety fixture: evaluates supplied test data only; it does not discover
// holders, mounts, controllers or volumes on a real system.
export function assessFixtureTopology(nodes, targetId) {
  if (!Array.isArray(nodes) || nodes.length > 1000 || typeof targetId !== 'string' || !targetId) return { safeForSimulation: false, reasons: ['invalid-topology'] };
  const byId = new Map();
  for (const node of nodes) {
    if (!node || typeof node.id !== 'string' || !node.id || byId.has(node.id) || !Array.isArray(node.parents) || !node.parents.every(p => typeof p === 'string' && p)) return { safeForSimulation: false, reasons: ['invalid-topology'] };
    byId.set(node.id, node);
  }
  if (!byId.has(targetId)) return { safeForSimulation: false, reasons: ['target-missing'] };
  // Cycles and missing graph references make the whole observation unusable.
  const visiting = new Set(), visited = new Set();
  function visit(id) {
    if (visiting.has(id) || !byId.has(id)) return false;
    if (visited.has(id)) return true;
    visiting.add(id);
    for (const parent of byId.get(id).parents) if (!visit(parent)) return false;
    visiting.delete(id); visited.add(id); return true;
  }
  if (![...byId.keys()].every(visit)) return { safeForSimulation: false, reasons: ['incomplete-or-cyclic-topology'] };
  const affected = new Set([targetId]);
  let changed = true;
  while (changed) {
    changed = false;
    for (const node of nodes) if (!affected.has(node.id) && node.parents.some(parent => affected.has(parent))) { affected.add(node.id); changed = true; }
  }
  const reasons = [];
  for (const id of affected) {
    const node = byId.get(id);
    for (const flag of ['system', 'boot', 'mounted', 'inUse', 'shared', 'readOnly', 'pagingActive', 'firmwareBusy', 'unaddressableRanges', 'scopeUncertain']) {
      if (node[flag] !== false) reasons.push(`${id}:${flag}-${node[flag] === true ? 'blocked' : 'unknown'}`);
    }
    if (node.parents.length > 1) reasons.push(`${id}:multiple-parents`);
  }
  return { safeForSimulation: reasons.length === 0, affected: [...affected], reasons };
}
