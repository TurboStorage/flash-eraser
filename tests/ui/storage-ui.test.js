// Where the storage driver shows: the drive list, the confirm box of the erase page and the Drive Data tab.
import test from 'node:test';
import assert from 'node:assert/strict';
import { loadPanel, textOf, findAll, flush } from '../kits/ui-fixture.js';
import { windowsDriverWords, SIT_HIGHER } from '../../src/drives/storage-driver.js';

const file = (service, version = '10.0.26100.1') => ({ service, file: `${service}.sys`, version, maker: 'Test Maker', description: 'Test filter' });
const stack = (disk) => windowsDriverWords({ controller: file('stornvme'), diskDriver: file(disk), filters: { disk: [file('partmgr')], volumes: [file('volsnap')] } });
const drive = (driverStack) => ({ id: 'disk-1', path: '\\\\.\\PhysicalDrive1', model: 'Test Drive', serial: 'SER1', size: 1e12, bus: 'NVMe', volumes: [], driverStack });

test('the drive list shows the driver under the drive', async () => {
  const d = drive(stack('disk'));
  const p = await loadPanel('app.js', { fetch: () => ({ body: { devices: [d], snapshotId: 's', observedAt: 'now' } }) });
  await flush(20);
  assert.ok(textOf(p.q('#devices')).includes('Standard Windows NVMe driver (disk.sys with stornvme.sys 10.0.26100.1)'));
});

test('the confirm box names the driver next to the drive, and says when no erase has run on it', async () => {
  for (const [disk, native] of [['disk', false], ['nvmedisk', true]]) {
    const d = drive(stack(disk));
    const p = await loadPanel('confirm-ui.js', { globals: { selected: d } });
    const shown = p.ctx.flashEraserConfirm.create('erase', () => {}).show();
    const text = textOf(p.q('#erase-drive'));
    assert.ok(text.includes(d.driverStack.text), text);
    assert.equal(/No erase has run on this driver yet/.test(text), native);
    assert.equal(Object.hasOwn(shown.expected, 'driver'), false, 'the driver is no part of the identity that is sent back');
  }
});

test('Drive Data lists the filter drivers or the layers, also when the drive could not be read', async () => {
  const p = await loadPanel('app.js', { fetch: () => ({ body: { devices: [] } }) });
  const body = () => textOf(p.q('#drive-data-body'));
  p.ctx.renderDriveData({ status: 'unavailable', reason: 'needs administrator' }, drive(stack('disk')));
  for (const part of ['Storage driver and filter drivers', 'On the disk: partmgr', 'On its volumes: volsnap', 'Test filter, Test Maker, 10.0.26100.1', SIT_HIGHER]) assert.ok(body().includes(part), part);
  p.ctx.renderAtaData({ status: 'unavailable', sections: {} }, drive({ system: 'linux', text: 'AHCI, the Linux SATA driver (ahci 3.0)', layers: ['software RAID (md, raid1)'], note: SIT_HIGHER }));
  for (const part of ['Storage driver and layers', 'software RAID (md, raid1)', SIT_HIGHER]) assert.ok(body().includes(part), part);
  assert.equal(findAll(p.q('#drive-data-body'), (n) => n.className === 'erase-hint').length, 1);
});
