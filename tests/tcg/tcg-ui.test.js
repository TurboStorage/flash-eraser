import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { queryTcg } from '../../src/tcg/tcg.js';

const SB2742 = Buffer.from(['00000094', '00000001', '00'.repeat(40), '0001100c', '51' + '00'.repeat(11), '0002200c', '41' + '00'.repeat(11),
  '03031010', '07fe0001' + '00'.repeat(12), '0402100c', '0201' + '00'.repeat(10), '04041020', '00000a0000000014000000030000' + '00'.repeat(18)].join(''), 'hex');

test('drive-data viewer shows the TCG summary and decoded features (including Data Removal Mechanism)', async () => {
  const exec = async (exe, args) => ({ stdout: args.includes('--secp=0') ? Buffer.from('000000000000000300010200' + '00'.repeat(500), 'hex') : Buffer.concat([SB2742, Buffer.alloc(2048 - SB2742.length)]) });
  const tcg = await queryTcg({ path: '/dev/nvme0n1' }, { platform: 'linux', identifyController: { oacs: { securitySendReceive: true } }, controller: '/dev/nvme0', execute: exec });
  const elements = new Map();
  const element = () => ({ textContent: '', className: '', disabled: false, hidden: false, open: false, title: '', children: [], setAttribute(n, v) { this[n] = v; }, append(...n) { this.children.push(...n); }, replaceChildren() { this.children = []; }, addEventListener(n, fn) { this[n] = fn; } });
  const document = { querySelector(sel) { if (!elements.has(sel)) elements.set(sel, element()); return elements.get(sel); }, createElement: element };
  const context = vm.createContext({ document, fetch: async () => ({ ok: true, json: async () => ({ devices: [] }) }) });
  vm.runInContext(await readFile(new URL('../../ui/app.js', import.meta.url), 'utf8'), context);
  context.__c = { status: 'reported', source: 'nvme-cli', tcg };
  vm.runInContext("renderDriveData(__c, { model: 'SB-2742', path: '/dev/nvme0n1' })", context);
  const text = n => [n.textContent, ...(n.children || []).map(text)].join(' ');
  const sections = elements.get('#drive-data-body').children.map(text);
  const main = sections.find(t => t.includes('Encryption and locking (TCG)'));
  assert.ok(main && main.includes('not-enabled') && main.includes('Pyrite SSC 2.0') && main.includes('0x00, 0x01, 0x02'));
  assert.ok(sections.some(t => t.includes('TCG feature 0x0002 Locking') && t.includes('lockingSupported') && t.includes('true')));
  assert.ok(sections.some(t => t.includes('TCG feature 0x0404 Data Removal Mechanism') && t.includes('blockErase') && t.includes('supportsDataRemoval') && t.includes('activeMechanism')));
});
