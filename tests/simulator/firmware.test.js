import test from 'node:test';
import assert from 'node:assert/strict';
import { SimulatedFirmware, reassessFirmware } from '../../simulator/firmware.js';

test('firmware-like operation continues after disconnect and is observed rather than replayed', () => {
  const firmware = new SimulatedFirmware();
  assert.throws(() => firmware.start({ eligibleForSimulation: false }), /blocked/);
  firmware.start({ eligibleForSimulation: true }); firmware.disconnect();
  assert.equal(reassessFirmware(firmware).status, 'interrupted');
  firmware.advance('completed'); firmware.reconnect();
  assert.equal(reassessFirmware(firmware).status, 'unverified');
  assert.throws(() => firmware.start({ eligibleForSimulation: true }), /blocked/);
  assert.equal(firmware.starts, 1);
});
test('failure remains failure after reconnect', () => {
  const firmware = new SimulatedFirmware(); firmware.start({ eligibleForSimulation: true });
  firmware.disconnect(); firmware.advance('failed'); firmware.reconnect();
  assert.equal(reassessFirmware(firmware).status, 'failed');
});
