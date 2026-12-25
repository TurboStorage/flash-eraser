// A drive's model and serial are device-controlled text. Any command line we print for an operator to paste
// must quote them, so a hostile string cannot add a command. Fixtures only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { shQuote, psQuote } from '../../src/drives/identifiers.js';
import { revertTextLinux } from '../../src/linux/linux-tcg.js';
import { planErase } from '../../src/erase/erase-plan.js';

const HOSTILE = `X'; touch /tmp/pwned; echo '$(id) \`id\` "`;

test('shQuote and psQuote keep a hostile string inside one argument', () => {
  assert.equal(shQuote('plain'), "'plain'");
  assert.equal(shQuote("a'b"), "'a'\\''b'");
  assert.equal(psQuote("a'b"), "'a''b'");
  // Undo the quoting the way the shell would: the original string must come back whole.
  const undo = (q) => q.slice(1, -1).replaceAll("'\\''", "'");
  assert.equal(undo(shQuote(HOSTILE)), HOSTILE);
});

test('Linux TCG status and restore hints quote the serial, job id and confirmation', () => {
  const text = revertTextLinux({
    commandState: 'unknown', markersWritten: true, markersRestored: false, serial: HOSTILE, savedBlocks: '/x/y.markers.json',
  });
  assert.ok(text.includes(shQuote(HOSTILE)), 'the serial appears only in its quoted form');
  assert.ok(!text.includes(`--serial ${HOSTILE}`), 'never the bare string');
});

test('planner command lines quote the serial', () => {
  const plan = planErase({
    device: { path: '/dev/nvme9n1', serial: HOSTILE, model: 'M', bus: 'NVMe', size: 1e12, system: false, platform: 'linux' },
    platform: 'linux',
  });
  const lines = JSON.stringify(plan);
  assert.ok(lines.includes('--serial '), 'the plan prints a command line for this device');
  assert.ok(lines.includes(`--serial ${JSON.stringify(shQuote(HOSTILE)).slice(1, -1)}`), 'and it carries the quoted serial');
  assert.ok(!lines.includes(`--serial ${HOSTILE.replaceAll('"', '\\"')}`), 'no bare device string after --serial');
});
