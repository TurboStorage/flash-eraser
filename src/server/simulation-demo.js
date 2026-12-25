import { runSimulation, simulationReport } from '../../simulator/workflow.js';
import { SimulatedAuthority } from '../../simulator/authority.js';
import { assessFixtureTopology } from '../../simulator/topology.js';
import { FixtureLeases } from '../../simulator/leases.js';
import { ProtocolFixture } from '../../simulator/protocol.js';
import { evaluatePreflight } from '../../simulator/preflight.js';

// Fixed data only. No caller-supplied paths, handles, commands or real devices.
export function runDemo(scenario) {
  const options = {
    consistent: { blocks: 32 }, aliasing: { blocks: 32, physicalBlocks: 16 },
    corruption: { blocks: 32, fault: 'corruption' }, interruption: { blocks: 32, fault: 'disconnect' },
    'firmware-completion': {}, 'firmware-disconnect': {}
  };
  if (!Object.hasOwn(options, scenario)) throw new TypeError('Unknown simulation scenario');
  const identity = { serial: 'SIMULATED-001', model: 'Memory fixture', stableId: 'fixture-001', size: 131072 };
  const firmware = scenario.startsWith('firmware-');
  const method = firmware ? 'simulated-sanitize' : 'simulated-overwrite';
  const device = { ...identity, scope: 'fixture', system: false, boot: false, mounted: false, inUse: false, readOnly: false, shared: false, pagingActive:false, firmwareBusy: false, unaddressableRanges: false, scopeUncertain: false,
    capabilities: { [method]: {state:'supported-accessible',scope:'fixture'} } };
  const plan = { identity, scope: 'fixture', method, confirmation: `SIMULATED-001 fixture ${method}` };
  const topology = assessFixtureTopology([{ ...device, id: identity.stableId, parents: [] }], identity.stableId);
  if (!topology.safeForSimulation) throw new Error('Fixture topology blocked');
  const authority = new SimulatedAuthority([{ principal: 'fixture-operator', stableId: identity.stableId, method: plan.method, scope: plan.scope }]);
  const token = authority.issue('fixture-operator', plan, [device]);
  if (!authority.consume(token, 'fixture-operator', plan, [device]).authorizedForSimulation) throw new Error('Simulation authorization failed');
  const leases = new FixtureLeases(), resources = ['fixture-controller', identity.stableId];
  const lease = leases.acquire('fixture-operator', resources);
  try {
    if (!leases.valid(lease, 'fixture-operator', resources)) throw new Error('Fixture lease expired');
    if (firmware) {
      const firmwareDevice = new ProtocolFixture({ protocol:'nvme', action:'sanitize', scope:'fixture', capability:'supported-accessible' });
      firmwareDevice.issue({ protocol:'nvme', action:'sanitize', scope:'fixture', preflight:evaluatePreflight(plan, [device]) });
      if (scenario === 'firmware-completion') firmwareDevice.advance('completed'); else firmwareDevice.setOnline(false);
      const status = firmwareDevice.observe().status === 'completed' ? 'unverified' : 'interrupted';
      return simulationReport({ schemaVersion:1, simulated:true, method:'simulated-nvme-sanitize', status,
        coverage:{requested:0,written:0,read:0,mismatched:0}, events:[{sequence:0,stage:'firmware-status',outcome:firmwareDevice.observe().status}] });
    }
    return simulationReport(runSimulation({ plan, inventory: [device], ...options[scenario] }));
  } finally { leases.release(lease, 'fixture-operator'); }
}
