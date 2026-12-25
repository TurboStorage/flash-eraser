// Organized drive report: one HTML page that lays out everything a drive reports and
// supports, in plain language with the code names beside them. Pure function of the
// collected data (see tools/drive-report.mjs); no device access here.
import { CONTROLLER_SPECS, SPEC_LABELS } from './controller-specs.js';
import { decodeFlashId } from './nand-decode.js';

const esc = v => String(v ?? '—').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const yes = v => v === true ? '<b class="ok">Yes</b>' : v === false ? '<b class="no">No</b>' : '<b class="unk">Unknown</b>';
const bytesH = b => { const n = Number(b); if (!Number.isFinite(n) || n <= 0) return '—'; const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']; let i = 0, x = n; while (x >= 1000 && i < u.length - 1) { x /= 1000; i++; } return `${x.toFixed(x < 10 ? 2 : 1)} ${u[i]}`; };
const row = (label, value, code = '', note = '') => `<tr><th>${esc(label)}${code ? `<code>${esc(code)}</code>` : ''}</th><td>${value}</td>${note !== null ? `<td class="note">${esc(note)}</td>` : ''}</tr>`;
const table = (title, rows, { open = true, intro = '' } = {}) => `<section><h3>${esc(title)}</h3>${intro ? `<p class="intro">${esc(intro)}</p>` : ''}<table>${rows.join('')}</table></section>`;

// NAND hint from the model string (some models carry the flash code).
const NAND_CODES = { B47R: 'Micron 176-layer TLC (B47R)', B58R: 'Micron 232-layer TLC (B58R)', BICS5: 'Kioxia BiCS5 112-layer', BICS6: 'Kioxia BiCS6 162-layer', BICS8: 'Kioxia BiCS8 218-layer' };
export function nandHint(model) {
  const m = String(model || '').toUpperCase().match(/\b(B47R|B58R|BICS[0-9])\b/);
  return m ? { code: m[1], name: NAND_CODES[m[1]] ?? m[1], basis: `model string "${model}"` } : null;
}

function capabilities(n) {
  const id = n.identifyController;
  if (!id) return [row('Identify Controller', '<b class="no">not read</b>', '', n.reason ?? '')];
  return [
    row('Sanitize: crypto erase', yes(id.sanicap.cryptoErase), 'SANICAP.CES', 'Erase by destroying the media encryption key.'),
    row('Sanitize: block erase', yes(id.sanicap.blockErase), 'SANICAP.BES', 'Erase every flash block, including spare area.'),
    row('Sanitize: overwrite', yes(id.sanicap.overwrite), 'SANICAP.OWS', 'Overwrite every block with a pattern.'),
    row('NVMe secure erase: user data', yes(id.oacs.formatNvm), 'OACS bit 1', 'Format NVM command, SES=1.'),
    row('NVMe secure erase: crypto', yes(id.fna.cryptoEraseSupported), 'FNA bit 2', 'Format NVM command, SES=2.'),
    row('NVMe secure erase scope', id.fna.formatAllNamespaces ? 'Whole drive (all namespaces)' : 'One namespace at a time', 'FNA bit 0', ''),
    row('Encryption / lock commands', yes(id.oacs.securitySendReceive), 'OACS bit 0', 'Security Send/Receive (TCG Opal/Pyrite).'),
    row('Self-test', yes(id.oacs.deviceSelfTest), 'OACS bit 4', id.selfTestMinutes ? `Extended test about ${id.selfTestMinutes} min.` : ''),
    row('Firmware update', yes(id.oacs.firmwareDownload), 'OACS bit 2', `${id.firmwareUpdates.slots} slot(s)${id.firmwareUpdates.slot1ReadOnly ? ', slot 1 read-only' : ''}${id.firmwareUpdates.activationWithoutReset ? ', live activation' : ''}.`),
    row('Namespace management', yes(id.oacs.namespaceManagement), 'OACS bit 3', ''),
    row('Volatile write cache', yes(id.volatileWriteCache), 'VWC', ''),
  ];
}

function erasePlanRows(plan) {
  if (!plan) return [row('Erase plan', 'not built', '', '')];
  return plan.methods.map(m => row(m.label, m.available ? `<b class="ok">Available</b><div class="cmd">${esc(m.dryRunCommand)}</div>${m.experimental ? `<div class="why">${esc(m.experimental)}</div>` : ''}` : `<b class="no">Blocked</b><div class="why">${esc(m.blockers[0] ?? '')}</div>` + (m.experimental ? `<div class="why">${esc(m.experimental)}</div>` : ''), m.method, m.scope ?? ''));
}

function health(s) {
  if (!s) return [row('SMART / Health log', '<b class="no">not read</b>', '02h', '')];
  const cw = s.criticalWarning;
  return [
    row('Critical warnings', cw.raw ? `<b class="no">0x${cw.raw.toString(16)}</b>` : '<b class="ok">None</b>', 'criticalWarning', Object.entries(cw).filter(([k, v]) => k !== 'raw' && v).map(([k]) => k).join(', ')),
    row('Temperature', `${s.temperature?.celsius ?? '—'} °C`, 'temperature', s.sensors?.length ? s.sensors.map(x => `sensor ${x.sensor}: ${x.celsius} °C`).join(', ') : ''),
    row('Rated life used', `${s.percentageUsed}%`, 'percentageUsed', 'Can exceed 100%.'),
    row('Spare blocks left', `${s.availableSparePercent}% (warns at ${s.spareThresholdPercent}%)`, 'availableSpare', ''),
    row('Data written', bytesH(s.dataWritten.bytes), 'dataUnitsWritten', `${s.dataWritten.units} units of 512,000 bytes`),
    row('Data read', bytesH(s.dataRead.bytes), 'dataUnitsRead', ''),
    row('Power-on hours', s.powerOnHours, 'powerOnHours', ''), row('Power cycles', s.powerCycles, 'powerCycles', ''),
    row('Unsafe shutdowns', s.unsafeShutdowns, 'unsafeShutdowns', 'Power lost without a clean shutdown.'),
    row('Media errors', s.mediaErrors === '0' ? '<b class="ok">0</b>' : `<b class="no">${esc(s.mediaErrors)}</b>`, 'mediaErrors', 'Unrecovered data errors.'),
    row('Error log entries', s.errorLogEntries, 'numErrLogEntries', ''),
    row('Time above warning / critical temp', `${s.warningTempMinutes} / ${s.criticalTempMinutes} min`, 'warningTempTime', ''),
    row('Controller busy time', `${s.controllerBusyMinutes} min`, 'controllerBusyTime', ''),
  ];
}

export function driveSection(d) {
  const n = d.nvme || {}, id = n.identifyController, ns = n.identifyNamespace, os = d.os || {}, pci = os.controller?.pci;
  const model = d.controllerModel ?? null, spec = model ? CONTROLLER_SPECS[model] : null;
  const hint = nandHint(id?.model ?? d.device.model);
  const fmt = ns?.formats?.find(f => f.inUse);
  const link = os.controller?.link;
  const memory = !id ? 'Unknown' : id.hmbPreferred ? `No onboard DRAM likely; asks for ${Math.round(id.hmbPreferred * 4096 / 1048576)} MiB host memory (HMB)` : spec?.dram ? `Onboard DRAM (controller supports ${spec.dram.value})` : 'Onboard DRAM likely (drive asks for no host memory)';
  const glance = [
    row('Controller', `${esc(model ?? 'not in database')}${pci ? ` <span class="dim">PCI ${esc(pci.vendorId)}:${esc(pci.deviceId)}</span>` : ''}`, 'PCI device ID', ''),
    row('Flash (NAND)', hint ? `${esc(hint.name)} <span class="dim">(from the ${esc(hint.basis)})</span>` : 'Not reported by standard commands', '', 'Exact flash ID needs the vendor read.'),
    row('Memory', esc(memory), 'HMPRE', ''),
    row('Host link now / max', link ? `${esc(link.currentSpeed)} x${esc(link.currentWidth)} / ${esc(link.maxSpeed)} x${esc(link.maxWidth)}` : '—', 'PCIe', ''),
    row('Capacity', id ? `${bytesH(id.totalCapacityBytes)} <span class="dim">(${esc(id.totalCapacityBytes)} bytes)</span>` : bytesH(d.device.size), 'TNVMCAP', ''),
    row('Sector size', fmt ? `${fmt.lbaBytes} bytes (supports ${ns.formats.map(f => f.lbaBytes).join(', ')})` : '—', 'LBAF', ''),
    row('Firmware', `${esc(id?.firmware)}${n.logs?.firmware ? ` <span class="dim">slot ${n.logs.firmware.activeSlot} active</span>` : ''}`, 'FR', ''),
    row('NVMe version', esc(id?.version), 'VER', ''),
    row('Encryption / locking', esc(d.tcg?.summary ?? 'not read'), 'TCG Level 0', ''),
    row('Erase support', id ? esc([id.sanicap.cryptoErase && 'Sanitize crypto', id.sanicap.blockErase && 'Sanitize block', id.sanicap.overwrite && 'Sanitize overwrite', id.oacs.formatNvm && `NVMe secure erase${id.fna.cryptoEraseSupported ? ' (+crypto)' : ''}`].filter(Boolean).join(', ') || 'none') : '—', '', ''),
  ];
  if (d.perf?.status === 'reported') {
    const p = d.perf;
    const activity = p.quiet === true ? '<b class="ok">Quiet</b> (no background I/O observed)' : p.quiet === false ? `<b class="no">Active</b> (${bytesH(p.deltaReadBytes)} read, ${bytesH(p.deltaWriteBytes)} written, queue ${p.queueDepth ?? 0})` : '—';
    const ctx = [p.ioScheduler ? `scheduler: ${p.ioScheduler}` : null, p.writeCachePolicy ? `cache: ${p.writeCachePolicy}` : null].filter(Boolean).join(', ');
    glance.push(row('Host I/O context', activity, esc(p.source ?? ''), ctx));
  }
  const specRows = spec ? Object.entries(spec).filter(([k]) => k !== 'partNumber').map(([k, v]) => row(SPEC_LABELS[k] ?? k, esc(v.value), '', `source: ${v.source}`)) : [row('Published specs', 'Controller not in the specs database', '', '')];
  if (spec) specRows.unshift(row('Part number', esc(spec.partNumber), '', ''));
  const ps = (n.powerStates || []).map(p => row(`Power state ${p.state}`, `${p.maxWatts} W${p.nonOperational ? ' (sleep)' : ''}`, `PS${p.state}`, `entry ${p.entryLatencyUs} µs, exit ${p.exitLatencyUs} µs${p.idleWatts != null ? `, idle ${p.idleWatts} W` : ''}`));
  const feats = Object.entries(n.features || {}).map(([name, f]) => row(name, f.error ? `<span class="dim">not returned</span>` : esc(Object.entries(f).filter(([k]) => !['fid', 'dw0'].includes(k)).map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join(', ') || f.dw0), `FID 0x${f.fid.toString(16).padStart(2, '0')}`, f.dw0 ?? ''));
  const logsRead = Object.keys(n.logs || {}), logErrs = Object.entries(n.errors || {});
  const ci = n.controllerInfo || {};
  const lowLevel = d.vendor ? vendorRows(d.vendor) : d.reference ? referenceRows(d.reference) : [
    row('Controller CPU (cores, clock)', '<span class="dim">needs vendor read</span>', '', spec?.cpu ? `published: ${spec.cpu.value}` : ''),
    row('DRAM (type, size, speed)', '<span class="dim">needs vendor read</span>', '', spec?.dram ? `controller supports ${spec.dram.value}` : ''),
    row('NAND per channel / chip enable', '<span class="dim">needs vendor read</span>', '', spec?.channels ? `controller has ${spec.channels.value}` : ''),
    row('NAND interface speed', '<span class="dim">needs vendor read</span>', '', spec?.nandSpeed ? `controller up to ${spec.nandSpeed.value}` : ''),
  ];
  return `<article class="drive"><header><h2>${esc(id?.model ?? d.device.model)}</h2><p>${esc(d.host)} · ${esc(d.device.path)} · serial ${esc(id?.serial ?? d.device.serial)} · read ${esc(d.collectedAt)}${d.tool?.version ? ` · Flash Eraser ${esc(d.tool.version)}` : ''}</p></header>
  ${table('At a glance', glance)}
  ${table('Controller hardware (published specs)', specRows, { intro: model ? `Matched by PCI device ID ${pci?.vendorId}:${pci?.deviceId}.` : '' })}
  ${table('Low-level internals (CPU, DRAM, NAND)', lowLevel, { intro: d.vendor ? 'From the controller\'s vendor system-info read.' : d.reference ? `Not read live from this unit. ${d.vendorRefused ? `It refused the vendor read (${d.vendorRefused}). ` : ''}These values come from an archived VLO reading of the same model and firmware (${d.reference.model} ${d.reference.identifyFw}), so they describe this design, not necessarily this exact unit.` : 'Standard NVMe commands do not report these. They come from the controller\'s vendor system-info read, which has not been run on this drive.' })}
  ${table('What it supports', capabilities(n))}
  ${table(`Erase options on ${d.platform === 'win32' ? 'Windows' : 'Linux'} (dry run)`, erasePlanRows(d.plan))}
  ${table('Health (SMART)', health(n.logs?.smart))}
  ${table('Power states', ps.length ? ps : [row('Power states', '—', '', '')])}
  ${table('Settings (Get Features)', feats.length ? feats : [row('Features', 'not read', '', '')])}
  ${table('Logs and vendor data', [
    row('Standard logs read', esc(logsRead.join(', ') || 'none'), '', ''),
    row('Not returned', esc(logErrs.map(([k]) => k).join(', ') || 'none'), '', 'Engineering-sample firmware often omits Sanitize and supported-list logs.'),
    row('Vendor commands advertised', esc(ci.vendorAdminOpcodes?.join(', ') || (ci.vendorAdminOpcodes ? 'none' : 'unknown (command list log not returned)')), 'log 05h', ''),
    row('Vendor logs advertised', esc(ci.vendorLogPages?.join(', ') || (ci.vendorLogPages ? 'none' : 'unknown (supported-logs list not returned)')), 'log 00h', ''),
    row('Self-test history', esc(n.logs?.selfTest ? (n.logs.selfTest.results.length ? n.logs.selfTest.results.map(r => `${r.code}: ${r.result}`).join('; ') : 'never run') : 'not read'), 'log 06h', ''),
    row('Error log', esc(n.logs?.error ? `${n.logs.error.entries.length} entries` : 'not read'), 'log 01h', ''),
  ])}
  </article>`;
}

// Optional reference readings (a local dataset, not shipped) for the same model and firmware as this drive.
export function referenceFor(drive, records) {
  const model = String(drive.nvme?.identifyController?.model ?? drive.device?.model ?? '').trim();
  const fw = String(drive.nvme?.identifyController?.firmware ?? drive.device?.firmware ?? '').trim();
  const hits = (records || []).filter(r => String(r.model ?? '').trim() === model && String(r.identifyFw ?? '').trim() === fw);
  return hits.sort((a, b) => (b.banks?.length ?? 0) - (a.banks?.length ?? 0))[0] ?? null;
}

export function referenceRows(r) {
  const o = r.otherLines || {}, get = k => o[k] ?? null;
  const banks = r.banks || [];
  const decodes = [...new Set(banks.map(b => b.decode).filter(Boolean))];
  const rows = [
    row('Controller', esc(r.controller ?? '—'), 'Controller', `controller firmware ${r.controllerFw ?? '—'}`),
    row('CPU clock', get('CPU Clk') ? `${esc(get('CPU Clk'))} MHz` : '—', 'CPU Clk', ''),
    row('DRAM', [get('DRAM Type'), get('DRAM Size,MB') && `${get('DRAM Size,MB')} MB`, get('DRAM Clock,MHz') && `${get('DRAM Clock,MHz')} MHz`, get('DRAM Vendor')].filter(Boolean).map(esc).join(', ') || '—', 'DRAM Type / Size / Clock', ''),
    row('NAND channels / chip enables', `${esc(get('Flash Channel') ?? '—')} channels, ${esc(get('Flash CE') ?? '—')} CE${get('Interleave') ? `, interleave ${esc(get('Interleave'))}` : ''}`, 'Flash Channel / Flash CE', get('Flash CE Mask') ? `CE mask ${get('Flash CE Mask')}` : ''),
    row('NAND interface speed', get('FlashR Clk,MT') ? `read ${esc(get('FlashR Clk,MT'))} MT/s, write ${esc(get('FlashW Clk,MT') ?? '—')} MT/s` : '—', 'FlashR/FlashW Clk', ''),
    row('NAND geometry', [get('Block per CE') && `${get('Block per CE')} blocks/CE`, get('Page per Block') && `${get('Page per Block')} pages/block`, get('Bit Per Cell')].filter(Boolean).map(esc).join(', ') || '—', 'Block per CE / Page per Block', ''),
    row('Rated P/E cycles', esc(get('PE Cycle Limit') ?? '—'), 'PE Cycle Limit', ''),
    row('Power management chip', esc(get('PMIC Type') ?? '—'), 'PMIC Type', ''),
    row('NAND parts', banks.length ? `${banks.length} banks: ${esc(decodes.join('; '))}` : '—', 'Bank IDs', banks[0] ? `first ID ${banks[0].idHex}` : ''),
  ];
  const lock = (o.misc || []).filter(x => /lock|unlock/i.test(x));
  if (lock.length) rows.push(row('Firmware lock (at that reading)', esc(lock.join('; ')), 'misc', ''));
  return rows;
}

function vendorRows(v) {
  const rows = [row('Vendor read', v.ok ? '<b class="ok">Answered</b>' : `<b class="no">Refused</b>`, v.command ?? '', v.error ?? '')];
  if (v.controller) rows.push(row('Controller (internal name)', esc(v.controller), '', ''));
  for (const b of v.banks ?? []) { const d = decodeFlashId(b.idHex); rows.push(row(`NAND bank ${b.bank}`, `${esc(b.idHex)} <span class="dim">${esc(d.known?.name ?? [d.maker, d.cellType, d.diesPerCe && `${d.diesPerCe} die/CE`, d.pageKiB && `${d.pageKiB} KiB page`].filter(Boolean).join(', '))}</span>`, 'READ ID', '')); }
  return rows;
}

const CSS = `body{margin:0;padding:28px;font:13px/1.5 'Segoe UI',sans-serif;color:#eef0f4;background:#111214}
h1{margin:0 0 4px;font-size:24px}h1+p{margin:0 0 22px;color:#b9aeb8}.drive{margin:0 0 30px;padding:20px 22px;border:1px solid rgba(255,226,160,.4);border-top-color:rgba(255,255,255,.5);border-radius:6px;background:#1c1d21;box-shadow:4px 5px 0 rgba(209,165,77,.8)}
.drive header h2{margin:0;font-size:19px;color:#f3d18d}.drive header p{margin:2px 0 14px;color:#a99fab;font-size:12px}
section{margin:14px 0}h3{margin:0 0 6px;font-size:13px;letter-spacing:.06em;text-transform:uppercase;color:#e3b45a}.intro{margin:0 0 6px;color:#b9aeb8;font-size:12px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:6px 8px;border-bottom:1px solid rgba(255,255,255,.08)}th{width:30%;font-weight:600}th code{display:block;font:10px Consolas,monospace;color:#9a8f7a;font-weight:400}
td.note{width:32%;color:#a99fab;font-size:11.5px}.dim{color:#a99fab}.ok{color:#8fd694}.no{color:#ff8a80}.unk{color:#e3c27a}.cmd{margin-top:3px;font:11px Consolas,monospace;color:#d8e0ea}.why{margin-top:3px;font-size:11.5px;color:#c9b8b8}`;

export function renderReport(drives, { title = 'Flash Eraser drive report' } = {}) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style></head><body>
<h1>${esc(title)}</h1><p>${drives.length} drive(s). Read-only data from standard NVMe commands and the OS. Not a sanitization certificate. Contains serial numbers.</p>
${drives.map(driveSection).join('\n')}
</body></html>`;
}
