const $ = s => document.querySelector(s);
// Tell optional panels (monitor-ui.js, erase-ui.js) about selection and plan changes; absent outside a browser.
const emitUi = name => { if (typeof CustomEvent === 'function' && typeof document.dispatchEvent === 'function') document.dispatchEvent(new CustomEvent(name)); };
let devices = [], deviceButtons = [], selected = null, selectedHealth = null, selectedCapabilities = null, observedAt = null, snapshotId = null;
// Device-provided strings are untrusted. Make control and bidi characters
// visible rather than allowing them to reorder or hide displayed identifiers.
const display = value => String(value).replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, '�');
const field = (label, value) => {
  const row = document.createElement('div'); row.className = 'field';
  const a = document.createElement('span'), b = document.createElement('strong');
  a.textContent = display(label); b.textContent = display(value ?? 'Unknown'); row.append(a, b); return row;
};
function renderKvTable(entries, { plain = false, code = true } = {}) {
  const table = document.createElement('table'); table.className = 'kv-table';
  const tbody = document.createElement('tbody');
  for (const [k, v] of entries) {
    const tr = document.createElement('tr');
    const th = document.createElement('th'); th.scope = 'row';
    const hit = plain ? plainName(k) : null;
    th.textContent = display(hit ? hit[0] : k);
    if (hit && code) { const c = document.createElement('code'); c.textContent = display(k); th.append(c); }
    if (hit) th.title = hit[1];
    const td = document.createElement('td'); td.textContent = display(v ?? 'Unknown');
    tr.append(th, td); tbody.append(tr);
  }
  table.append(tbody);
  return table;
}
function renderMultiTable(headers, rows) {
  const table = document.createElement('table'); table.className = 'data-table';
  const thead = document.createElement('thead');
  const hr = document.createElement('tr');
  for (const h of headers) { const th = document.createElement('th'); th.scope = 'col'; th.textContent = display(h); hr.append(th); }
  thead.append(hr);
  const tbody = document.createElement('tbody');
  for (const r of rows) {
    const tr = document.createElement('tr');
    r.forEach((cell, idx) => {
      const el = document.createElement(idx === 0 ? 'th' : 'td');
      if (idx === 0) el.scope = 'row';
      if (cell && typeof cell === 'object') el.append(cell);
      else el.textContent = display(cell ?? '—');
      tr.append(el);
    });
    tbody.append(tr);
  }
  table.append(thead, tbody);
  return table;
}
function makePill(text, tone = '') {
  const span = document.createElement('span');
  span.className = `pill${tone ? ` ${tone}` : ''}`;
  span.textContent = display(text);
  return span;
}
function makeCapCard(label, value, subNodes = []) {
  const card = document.createElement('div'); card.className = 'cap-card';
  const l = document.createElement('div'); l.className = 'cap-card-label'; l.textContent = label;
  const v = document.createElement('div'); v.className = 'cap-card-value'; v.textContent = display(value);
  card.append(l, v);
  for (const n of subNodes) card.append(n);
  return card;
}
function renderCapabilitiesVisual(c, wrap) {
  wrap.replaceChildren();
  const grid = document.createElement('div'); grid.className = 'cap-grid';
  const id = c.identifyController, ci = c.controllerInfo, smart = c.logs?.smart, san = c.logs?.sanitize;

  // Card 1: Controller & Spec
  if (id || ci) {
    const sub = document.createElement('div'); sub.className = 'cap-card-sub';
    const parts = [];
    if (id?.firmware) parts.push(`FW ${id.firmware}`);
    if (id?.version) parts.push(`NVMe ${id.version}`);
    if (id?.namespaces != null) parts.push(id.namespaces > 1 ? `up to ${id.namespaces} namespaces` : '1 namespace');
    if (ci?.family || ci?.pci?.model || ci?.vendor) parts.push(`${ci.family || ci.pci?.model || 'Unidentified'} (VID ${ci.vendor || '?'})`);
    sub.textContent = parts.join(' · ');
    grid.append(makeCapCard('Controller & Firmware', id?.model || ci?.pci?.model || 'NVMe Device', [sub]));
  }

  // Card 2: Health & SMART
  if (smart) {
    const temp = smart.temperature?.celsius;
    const tempTone = temp >= 70 ? 'bad' : temp >= 55 ? 'warn' : 'ok';
    const pills = document.createElement('div'); pills.className = 'pill-row';
    pills.append(
      makePill(`${temp ?? '?'} °C`, temp != null ? tempTone : ''),
      makePill(`${smart.percentageUsed ?? '?'}% used`),
      makePill(`Spare ${smart.availableSparePercent ?? '?'}%`, smart.availableSparePercent != null && smart.availableSparePercent < 20 ? 'warn' : 'ok')
    );
    const sub = document.createElement('div'); sub.className = 'cap-card-sub';
    sub.textContent = `${smart.powerOnHours ?? '?'} hrs · ${smart.mediaErrors ?? 0} media err · ${smart.unsafeShutdowns ?? 0} unsafe shutdowns`;
    grid.append(makeCapCard('SMART & Thermal', smart.criticalWarning?.raw ? 'Warning active' : 'Healthy', [pills, sub]));
  }

  // Card 3: Sanitize and NVMe secure erase
  if (id) {
    const pills = document.createElement('div'); pills.className = 'pill-row';
    const sanMethods = ['cryptoErase', 'blockErase', 'overwrite'].filter(k => id.sanicap?.[k]);
    if (sanMethods.length) for (const m of sanMethods) pills.append(makePill(`Sanitize: ${m}`, 'ok'));
    else pills.append(makePill('No Sanitize', 'warn'));
    pills.append(makePill(id.oacs?.formatNvm ? 'NVMe secure erase' : 'No NVMe secure erase', id.oacs?.formatNvm ? 'ok' : ''));
    if (id.oacs?.securitySendReceive) pills.append(makePill('TCG / Security', 'ok'));
    const sub = document.createElement('div'); sub.className = 'cap-card-sub';
    sub.textContent = san ? `Last sanitize: ${san.status}${san.progressPercent != null ? ` (${san.progressPercent}%)` : ''}` : 'Sanitize log unavailable';
    grid.append(makeCapCard('Sanitize & Security', sanMethods.length ? 'Hardware Sanitize' : 'Limited Support', [pills, sub]));
  }

  // Card 4: TRIM & Encryption
  if (c.trim || c.encryption) {
    const pills = document.createElement('div'); pills.className = 'pill-row';
    if (c.trim) {
      const tone = c.trim.state === 'active-working' ? 'ok' : c.trim.state === 'active-failing' || c.trim.state === 'off' ? 'bad' : 'warn';
      pills.append(makePill(`TRIM: ${c.trim.state || 'unknown'}`, tone));
    }
    if (c.encryption) {
      const tone = c.encryption.encrypted === true ? 'warn' : c.encryption.encrypted === false ? 'ok' : '';
      pills.append(makePill(c.encryption.encrypted === true ? 'Encrypted' : c.encryption.encrypted === false ? 'Not Encrypted' : 'Encryption: partial', tone));
    }
    const sub = document.createElement('div'); sub.className = 'cap-card-sub';
    sub.textContent = [c.trim?.summary, ...(c.encryption?.items?.map(i => `${i.layer}: ${i.summary}`) ?? [])].filter(Boolean).join(' · ');
    grid.append(makeCapCard('TRIM & Encryption', c.trim?.state === 'active-working' ? 'TRIM Active' : 'Status', [pills, sub]));
  }
  if (grid.children.length) wrap.append(grid);

  // Vendor Commands & Log Pages table
  if (ci && (ci.vendorAdminOpcodes || ci.vendorLogPages || ci.flashId)) {
    const vTitle = document.createElement('h4'); vTitle.className = 'detail-subtitle'; vTitle.textContent = 'Vendor Commands & Log Pages';
    wrap.append(vTitle);
    const vRows = [];
    if (ci.vendorAdminOpcodes) {
      const box = document.createElement('div');
      const pr = document.createElement('div'); pr.className = 'pill-row';
      if (ci.vendorAdminOpcodes.length) {
        ci.vendorAdminOpcodes.forEach(op => {
          const p = makePill(op, 'mono');
          p.title = 'Undocumented NVMe vendor-specific Admin opcode (0xC0–0xFF range)';
          pr.append(p);
        });
      } else pr.textContent = 'None advertised';
      const hint = document.createElement('p'); hint.className = 'pill-note';
      hint.textContent = [
        'NVMe 0xC0–0xFF vendor-specific Admin opcodes advertised by Commands Supported & Effects (Log 05h).',
        'They are maker-specific and undocumented.'
      ].join(' ');
      box.append(pr, hint);
      vRows.push(['Vendor admin opcodes', box]);
    }
    if (ci.vendorLogPages) {
      const box = document.createElement('div');
      const pr = document.createElement('div'); pr.className = 'pill-row';
      if (ci.vendorLogPages.length) {
        ci.vendorLogPages.forEach(pg => {
          const p = makePill(pg, 'mono');
          p.title = 'Vendor-specific NVMe Log Page (0xC0–0xFF); layout is undocumented';
          pr.append(p);
        });
      } else pr.textContent = 'None advertised';
      const hint = document.createElement('p'); hint.className = 'pill-note';
      hint.textContent = 'NVMe 0xC0–0xFF vendor-specific log pages advertised in Supported Log Pages (Log 00h). Layouts are undocumented; use Drive Data → Probe vendor logs C0h–FFh to inspect raw hex.';
      box.append(pr, hint);
      vRows.push(['Vendor log pages', box]);
    }
    if (ci.flashId) vRows.push([`Flash ID (${ci.flashId.opcodes.join('/')})`, `Not run · Reachable on Windows: ${ci.flashId.windowsReachable}`]);
    wrap.append(renderMultiTable(['Capability', 'Reported Values & Meaning'], vRows));
  }

  // Erase Plan table
  if (c.erasePlan?.methods?.length) {
    const eTitle = document.createElement('h4'); eTitle.className = 'detail-subtitle';
    eTitle.textContent = `Erase Plan (Dry Run) — ${c.erasePlan.recommended ? `Recommended: ${routeLabel(c.erasePlan)}` : 'No in-OS method available'}`;
    wrap.append(eTitle);
    wrap.append(renderMultiTable(
      ['Erase Route', 'Level', 'Status', 'Details / Blockers'],
      c.erasePlan.methods.map(m => {
        const lvl = makePill(String(m.assurance ?? '—').toUpperCase(), m.assurance === 'clear' ? 'warn' : m.assurance ? 'ok' : '');
        const st = makePill(m.available ? 'Available' : 'Blocked', m.available ? 'ok' : 'bad');
        let detail;
        if (m.available) {
          detail = m.dryRunCommand || 'Ready';
        } else {
          // Blockers first, then the row's notes (erase time, etc.) in the same small style as the route list.
          let top = m.supportUnknown || 'Unavailable';
          if (m.blockers?.length) {
            top = document.createElement('ul'); top.className = 'blocker-list';
            for (const b of m.blockers) { const li = document.createElement('li'); li.textContent = display(b); top.append(li); }
          }
          const notes = (m.warnings ?? []).filter((w) => w !== m.hardwareNotice);
          if (notes.length) {
            detail = document.createElement('div');
            const s = document.createElement('small'); s.className = 'erase-warn'; s.textContent = notes.map((w) => display(w)).join(' ');
            detail.append(top, s);
          } else detail = top;
        }
        return [m.label, lvl, st, detail];
      })
    ));
  }
}
const capacity = n => {
  if (!Number.isSafeInteger(n) || n <= 0) return 'Unknown';
  if (n < 1e6) return `${n.toLocaleString()} bytes`;
  if (n < 1e9) return `${(n / 1e6).toFixed(2)} MB · ${(n / 1024 ** 2).toFixed(2)} MiB`;
  if (n < 1e12) return `${(n / 1e9).toFixed(2)} GB · ${(n / 1024 ** 3).toFixed(2)} GiB`;
  return `${(n / 1e12).toFixed(2)} TB · ${(n / 1024 ** 4).toFixed(2)} TiB`;
};
function show(d) {
  selected = d; selectedHealth = null; selectedCapabilities = null; $('#export').disabled = false; $('#readable-report').disabled = false; $('#health').disabled = !d.id; $('#capabilities').disabled = !d.id; $('#health-result').textContent = ''; $('#capabilities-result').textContent = '';
  $('#health-table')?.replaceChildren(); $('#capabilities-table')?.replaceChildren();
  if ($('#capabilities-raw-wrap')) $('#capabilities-raw-wrap').hidden = true;
  if ($('#selected-pill')) { $('#selected-pill').hidden = false; $('#selected-pill').textContent = `${display(d.shownModel || d.model || 'Unknown device')} · ${display(d.path || '')}`; }
  if ($('#drive-data-empty')) $('#drive-data-empty').hidden = false;
  if ($('#scan-empty')) $('#scan-empty').hidden = true;
  if ($('#tools-erase-empty')) $('#tools-erase-empty').hidden = true;
  // Drive data belongs to the drive it was read from: clear it so another drive never shows it.
  if ($('#drive-data')) { $('#drive-data').hidden = true; $('#drive-data-body')?.replaceChildren(); $('#export-dump').disabled = true; $('#probe-vendor').disabled = true; }
  for (const item of deviceButtons) { const active = item.device === d; item.button.className = 'device' + (active ? ' selected' : ''); item.button.setAttribute('aria-pressed', active ? 'true' : 'false'); }
  emitUi('fe:select');
  const box = $('#detail'); box.className = 'detail'; box.replaceChildren();
  const title = document.createElement('h3'); title.textContent = display(d.shownModel || d.model || 'Unknown device'); box.append(title);
  box.append(renderKvTable([
    ['Device path', d.path], ['Serial number', d.serial], ['Reported unique ID', d.reportedUniqueId], ['Firmware', d.firmware ? `${d.firmware}${d.firmwareSource ? ` · ${d.firmwareSource}` : ''}${d.firmwareNote ? ` · ${d.firmwareNote}` : ''}` : null], ['Reported capacity', capacity(d.size)], ['Connection', d.bus],
    ['Media', d.media ? `${d.media}${d.mediaSource ? ` · ${d.mediaSource}` : ''}` : (d.mediaSource ?? null)], ['Logical sector', d.logicalSector ? `${d.logicalSector} bytes` : null],
    ['Physical sector', d.physicalSector ? `${d.physicalSector} bytes` : null], ['OS health', d.health],
    ['OS operational status', d.operational], ['System / boot', d.system === true || d.boot === true ? 'Yes' : d.system === false && d.boot === false ? 'No' : 'Unknown'],
    [d.source === 'Linux lsblk' ? 'Active swap observed' : 'Active page file observed', (d.swap === true || d.pageFile === true) ? 'Yes' : (d.swap === false || d.pageFile === false) ? 'No (none found on this disk’s volumes)' : 'Unknown'], ['Partition style', d.partitionStyle], ['Storage pool member', d.poolMember === true ? 'Yes' : d.poolMember === false ? 'No' : null], ['Paging observation source', d.pagingSource], ['Read only', d.readOnly === true ? 'Yes' : d.readOnly === false ? 'No' : 'Unknown'], ['Source', d.source]
  ]));
  const label = document.createElement('h4'); label.className = 'detail-subtitle'; label.textContent = 'Reported partitions and devices'; box.append(label);
  if (!Array.isArray(d.volumes) || !d.volumes.length) {
    const empty = document.createElement('p'); empty.className = 'volumeempty';
    empty.textContent = Array.isArray(d.volumes) ? 'None reported; other storage relationships may not be visible.' : 'Unavailable; storage relationships have not been established.';
    box.append(empty);
  } else {
    box.append(renderMultiTable(
      ['Path / Partition', 'Type', 'Filesystem', 'Mountpoints', 'Holders'],
      d.volumes.map(v => [
        v.path || (v.partition ? `Partition ${v.partition}` : 'Unknown path'),
        v.type || '—',
        v.filesystem || '—',
        Array.isArray(v.mountpoints) && v.mountpoints.length ? v.mountpoints.join(', ') : '—',
        v.topology ? (Array.isArray(v.topology.holders) ? (v.topology.holders.join(', ') || 'None') : 'Unknown') : '—'
      ])
    ));
  }
  if (d.topology) {
    box.append(renderKvTable([
      ['Reported holders', Array.isArray(d.topology.holders) ? (d.topology.holders.join(', ') || 'None reported') : 'Unknown'],
      ['Reported backing devices', Array.isArray(d.topology.slaves) ? (d.topology.slaves.join(', ') || 'None reported') : 'Unknown']
    ]));
  }
  const note = document.createElement('div'); note.className = 'detailnote';
  note.textContent = [...(Array.isArray(d.warnings) ? d.warnings : []), 'Capacity and identity are reported by the device and OS. They do not establish real capacity or authenticity. Use Drive info & erase plan to see erase capabilities.'].join(' '); box.append(note);
}
// Windows disk number from the inventory path (\\.\PhysicalDriveN); null elsewhere (Linux paths).
const diskNumber = d => { const m = /PhysicalDrive(\d+)$/.exec(typeof d?.path === 'string' ? d.path : ''); return m ? Number(m[1]) : null; };
// The shortest serial ending (4 characters or more) no other listed drive shares, so drives
// of the same model can be told apart without relying on the disk number, which can change.
function serialSuffix(d, all) {
  const s = typeof d.serial === 'string' ? d.serial.trim() : '';
  if (!s) return null;
  const others = all.filter(x => x !== d && typeof x.serial === 'string').map(x => x.serial.trim().toUpperCase());
  for (let n = 4; n < s.length; n++) { const tail = s.slice(-n).toUpperCase(); if (!others.some(o => o.endsWith(tail))) return `…${s.slice(-n)}`; }
  return s;
}
const LEASED_TEXT = { erase: 'an erase job', scan: 'a media scan', selftest: 'a self-test command', 'drive-action': 'a drive action' };
function render() {
  const box = $('#devices'); box.replaceChildren(); deviceButtons = [];
  // By disk number; drives without one keep the server's order after them (stable sort).
  const order = devices.map((d, i) => ({ d, i, n: diskNumber(d) })).sort((a, b) => (a.n === null) - (b.n === null) || (a.n ?? 0) - (b.n ?? 0) || a.i - b.i).map(x => x.d);
  for (const d of order) {
    const button = document.createElement('button'); button.className = 'device' + (d === selected ? ' selected' : '');
    button.setAttribute('aria-pressed', d === selected ? 'true' : 'false');
    const icon = document.createElement('span'); icon.className = 'driveicon'; icon.textContent = '▤'; icon.setAttribute('aria-hidden', 'true');
    const body = document.createElement('span'); body.className = 'devicebody';
    const name = document.createElement('strong'); name.textContent = display(d.shownModel || d.model || 'Unknown device');
    // The system or boot disk is marked in the list itself, not only in the details.
    if (d.system === true || d.boot === true) { const badge = document.createElement('span'); badge.className = 'devbadge system'; badge.textContent = 'System disk'; name.append(' ', badge); }
    // A long operation of this server holds the disk (server.js disk lease, `leased`); unknown kinds are not shown raw.
    if (typeof d.leased === 'string' && d.leased) { const badge = document.createElement('span'); badge.className = 'devbadge inuse'; badge.textContent = 'In use'; badge.title = `In use: ${LEASED_TEXT[d.leased] ?? 'another operation'} is running on this disk`; name.append(' ', badge); }
    const n = diskNumber(d), suffix = serialSuffix(d, devices);
    const sub = document.createElement('small'); sub.textContent = display([n !== null ? `Disk ${n}` : d.path, d.bus || 'Unknown connection', suffix ? `S/N ${suffix}` : 'no serial reported'].filter(Boolean).join(' · ')); body.append(name, sub);
    if (d.driverStack) { const drv = document.createElement('small'); drv.className = 'devdriver'; drv.textContent = display(d.driverStack.text); body.append(drv); }
    const size = document.createElement('span'); size.className = 'size'; size.textContent = capacity(d.size);
    button.append(icon, body, size); button.addEventListener('click', () => show(d)); box.append(button); deviceButtons.push({ button, device: d });
  }
}
async function refresh() {
  $('#status').textContent = 'Discovering devices…'; $('#refresh').disabled = true; $('#export').disabled = true; $('#readable-report').disabled = true; $('#health').disabled = true; $('#capabilities').disabled = true; $('#health-result').textContent = ''; $('#capabilities-result').textContent = '';
  $('#health-table')?.replaceChildren(); $('#capabilities-table')?.replaceChildren();
  if ($('#capabilities-raw-wrap')) $('#capabilities-raw-wrap').hidden = true;
  if ($('#selected-pill')) $('#selected-pill').hidden = true;
  if ($('#drive-data-empty')) $('#drive-data-empty').hidden = false;
  if ($('#scan-empty')) $('#scan-empty').hidden = false;
  if ($('#tools-erase-empty')) $('#tools-erase-empty').hidden = false;
  selected = null; selectedHealth = null; selectedCapabilities = null; emitUi('fe:refresh'); devices = []; observedAt = null; snapshotId = null; $('#count').textContent = '—'; $('#detail').className = 'empty';
  $('#detail').textContent = 'Select a device after discovery'; render();
  try {
    // The server refuses /api/devices without this header (403).
    const r = await fetch('/api/devices', { headers: { 'X-Flash-Eraser-Request': 'devices' } }); const data = await r.json(); if (!r.ok) throw Error(data.error);
    devices = data.devices; observedAt = typeof data.observedAt === 'string' ? data.observedAt : null; snapshotId = typeof data.snapshotId === 'string' ? data.snapshotId : null; $('#count').textContent = devices.length; $('#status').textContent = devices.length ? '' : 'No drives reported by the operating system.'; render();
  } catch (e) { $('#status').textContent = `Unable to discover devices: ${display(e.message)}`; $('#detail').textContent = 'Device information unavailable'; }
  finally { $('#refresh').disabled = false; }
}
const appVersion = () => document.querySelector('#app-version')?.textContent || null;
function downloadJson(filename, report) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
  const link = document.createElement('a'); link.href = url; link.download = filename; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}
function exportInventory() {
  if (!selected) return;
  const report = { schemaVersion: 1, kind: 'read-only-inventory', tool: { name: 'Flash Eraser', version: appVersion() }, observedAt, generatedAt: new Date().toISOString(),
    notice: 'Not a sanitization certificate. No erase, capacity verification, or independent identity validation was performed.', device: selected, health: selectedHealth, capabilities: selectedCapabilities };
  downloadJson('flash-eraser-inventory.json', report);
}
function exportReadableInventory() {
  if (!selected) return;
  const escape = value => display(value ?? 'Unknown').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
  const volumes = !Array.isArray(selected.volumes) ? 'Unknown' : !selected.volumes.length ? 'None reported; other relationships may be missing.' : selected.volumes.map(v => [v.path || (v.partition ? `Partition ${v.partition}` : 'Unknown path'),v.type,v.filesystem,...(v.mountpoints || [])].filter(Boolean).join(' · ')).join(' | ');
  const observation = value => value ? Object.entries(value).filter(([,v]) => v !== null && v !== undefined).map(([k,v]) => `${k.replace(/([a-z])([A-Z])/g, '$1 $2')}: ${v}`).join(' · ') : 'Not performed';
  const rows = [['Flash Eraser version', appVersion()], ['Inventory observed', observedAt], ['Model', selected.shownModel || selected.model], ['Serial number', selected.serial], ['Reported unique ID', selected.reportedUniqueId], ['Firmware', selected.firmware], ['Path', selected.path], ['Connection', selected.bus], ['Storage driver', selected.driverStack?.text], ['Reported capacity', capacity(selected.size)], ['Logical sector bytes', selected.logicalSector], ['System flag', selected.system], ['Boot flag', selected.boot], ['Read-only flag', selected.readOnly], ['Paging or swap observed', selected.pageFile === true || selected.swap === true ? 'Yes' : 'Unknown'], ['Paging observation source', selected.pagingSource], ['Reported partitions and devices', volumes], ['Inventory warnings', selected.warnings?.length ? selected.warnings.join(' ') : 'None reported; this does not establish safety.'], ['Source', selected.source], ['Health query', observation(selectedHealth)], ['NVMe inquiry', observation(selectedCapabilities)]];
  const body = rows.map(([label,value]) => `<tr><th>${escape(label)}</th><td>${escape(value)}</td></tr>`).join('');
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Flash Eraser inventory</title><style>body{font:16px system-ui,sans-serif;max-width:900px;margin:2em auto;padding:0 1em;color:#20242a}h1{font-size:1.6em}.notice{border:2px solid #8a5300;padding:1em}table{border-collapse:collapse;width:100%;margin-top:1em}th,td{text-align:left;vertical-align:top;border-bottom:1px solid #ccc;padding:.6em;overflow-wrap:anywhere}th{width:32%}</style></head><body><h1>Read-only inventory</h1><p class="notice"><strong>Not a sanitization certificate.</strong> No erase, capacity verification or independent identity validation was performed. Values are OS or device reports and can be incomplete or inaccurate.</p><table>${body}</table></body></html>`;
  const url=URL.createObjectURL(new Blob([html],{type:'text/html'})); const link=document.createElement('a'); link.href=url; link.download='flash-eraser-inventory.html'; link.click(); setTimeout(()=>URL.revokeObjectURL(url),0);
}
const routeLabel = (plan) => { const m = plan.methods.find((x) => x.method === plan.recommended); return m?.experimental ? `${m.label} (${m.experimental.replace(/\.$/, '')})` : m?.label ?? plan.recommended; };
function nvmeSummary(c) {
  const lines = [];
  if (c.status !== 'reported') lines.push(`NVMe information unavailable (${c.reason ?? 'no reason reported'}). Routes that need NVMe commands are blocked; the overwrite route works on any drive Windows can write to.`);
  const id = c.identifyController, smart = c.logs?.smart, san = c.logs?.sanitize;
  if (id) {
    lines.push(`${id.model} · firmware ${id.firmware} · NVMe ${id.version ?? '?'} · ${id.namespaces} namespace(s)`);
    const sanitize = ['cryptoErase', 'blockErase', 'overwrite'].filter(k => id.sanicap[k]).join(', ') || 'none';
    lines.push(`Sanitize support: ${sanitize}. NVMe secure erase: ${id.oacs.formatNvm ? 'yes' : 'no'}${id.oacs.formatNvm ? ` (crypto erase ${id.fna.cryptoEraseSupported ? 'yes' : 'no'}, applies to ${id.fna.formatAllNamespaces ? 'all namespaces' : 'one namespace'})` : ''}. Security send/receive: ${id.oacs.securitySendReceive ? 'yes' : 'no'}.`);
  }
  const ci = c.controllerInfo;
  if (ci) {
    lines.push(`Controller: ${ci.family ? ci.family : 'not identified'} (vendor ${ci.vendor}; ${ci.basis}).`);
    if (ci.vendorAdminOpcodes) lines.push(`Vendor admin commands the drive advertises: ${ci.vendorAdminOpcodes.length ? ci.vendorAdminOpcodes.join(', ') : 'none'}.`);
    if (ci.vendorLogPages) lines.push(`Vendor log pages advertised: ${ci.vendorLogPages.length ? ci.vendorLogPages.join(', ') : 'none'}.`);
    if (ci.flashId) lines.push(`Flash ID (vendor command ${ci.flashId.opcodes.join('/')}): not run. Reachable on Windows: ${ci.flashId.windowsReachable}.`);
  }
  if (smart) lines.push(`Health: ${smart.temperature?.celsius ?? '?'} °C, ${smart.percentageUsed}% used, spare ${smart.availableSparePercent}%, ${smart.powerOnHours} power-on hours, ${smart.mediaErrors} media errors, ${smart.unsafeShutdowns} unsafe shutdowns.`);
  if (san) lines.push(`Last sanitize: ${san.status}${san.progressPercent != null ? ` (${san.progressPercent}%)` : ''}.`);
  if (c.trim) lines.push(`TRIM: ${c.trim.summary}.`);
  if (c.encryption) lines.push(`Encryption: ${c.encryption.items.map((i) => `${i.layer}: ${i.summary}`).join(' · ')}.`);
  const plan = c.erasePlan;
  if (plan) {
    lines.push(`Erase plan (dry run, nothing sent): ${plan.recommended ? `recommended ${routeLabel(plan)}` : 'no in-OS method available'}.`);
    for (const m of plan.methods) lines.push(`• ${m.label}: ${m.available ? `available → ${m.dryRunCommand}` : `blocked: ${m.blockers.join(' ')}`}`);
  }
  const errs = Object.entries(c.errors || {});
  if (errs.length) lines.push(`Not read: ${errs.map(([k, v]) => `${k} (${v})`).join('; ')}.`);
  return lines.join('\n');
}
// The storage driver, and the filter drivers (Windows) or layers (Linux) on the drive, from the drive listing.
function storageSection(target) {
  const s = target.driverStack, linux = s?.system === 'linux';
  const rows = [['Storage driver', s?.text ?? 'Not reported']];
  const notReadRow = `Not read${s?.reason ? `: ${s.reason}` : ''}`;
  if (linux) {
    if (!Array.isArray(s.layers)) rows.push(['Layers', notReadRow]);
    else if (!s.layers.length) rows.push(['Layers', 'None found on the disk or its partitions']);
    else rows.push(...s.layers.map((kind, i) => [`Layer ${i + 1}`, kind]));
  } else if (s) {
    if (!s.filters) rows.push(['Filter drivers', notReadRow]);
    else {
      const all = [...s.filters.disk.map((f) => ['On the disk', f]), ...s.filters.volumes.map((f) => ['On its volumes', f])];
      if (!all.length) rows.push(['Filter drivers', 'None found on the disk or its volumes']);
      else rows.push(...all.map(([where, f]) => [`${where}: ${f.service}`, [f.description, f.maker, f.version].filter(Boolean).join(', ') || 'no details read']));
    }
  }
  const box = dataSection(linux ? 'Storage driver and layers' : 'Storage driver and filter drivers', rows, { open: true, plain: false });
  if (s?.note) { const p = document.createElement('p'); p.className = 'erase-hint'; p.textContent = s.note; box.append(p); }
  return box;
}
// SATA drive data (read only), shown in the same Drive data section as NVMe. Vendor-probe stays off for SATA.
const yn = (v) => (v === true ? 'yes' : v === false ? 'no' : '—');
// A string with bytes outside printable ASCII is shown as its raw hex, never a substituted value.
const strShown = (s) => (s.text === null ? `raw hex ${s.rawHex}` : txt(s.text));
const txt = (v) =>(v === null || v === undefined || v === '' ? '—' : typeof v === 'object' ? JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? x.toString() : x)) : String(v));
function ataSummary(a) {
  if (a.scsi) return `SAS drive data (read only): ${a.status} · serial ${a.scsi.identifySerial} · ${a.scsi.blockLength ?? '?'}-byte blocks · ${a.scsi.media ?? 'media not reported'}`;
  const id = a.sections?.identify?.identify;
  const parts = [`SATA drive data (read only): ${a.status}`];
  if (a.reason) parts.push(a.reason);
  if (id) parts.push(`${id.strings.model.text || 'SATA drive'} · ${id.media.kind ?? 'media not reported'}`);
  const errs = Object.keys(a.errors ?? {});
  if (errs.length) parts.push(`not read: ${errs.join(', ')}`);
  return parts.join(' · ');
}
function renderAtaData(a, target) {
  const body = $('#drive-data-body'); if (!body) return;
  body.replaceChildren(); $('#drive-data').hidden = false; $('#export-dump').disabled = true; $('#probe-vendor').disabled = true;
  if ($('#drive-data-empty')) $('#drive-data-empty').hidden = true;
  $('#drive-data-title').textContent = `${target.shownModel || target.model || 'Drive'} · ${target.path || ''}`;
  body.append(storageSection(target));
  if (a.scsi) {
    body.append(dataSection('SAS drive data (read only)', [['Status', a.status], ['Serial (VPD page 80h)', a.scsi.identifySerial], ['Designator', a.scsi.designator ?? '—'], ['Logical block length (bytes)', txt(a.scsi.blockLength)], ['Logical blocks', txt(a.scsi.blocks)], ['Medium', a.scsi.media ?? 'not reported'],
      ...Object.entries(a.scsi.support).map(([id, s]) => [`Reports ${id.replace('scsi-sanitize-', 'sanitize ')}`, s])], { open: true, plain: false }));
    return;
  }
  body.append(dataSection('SATA drive data (read only)', [['Status', a.status], ['Reason', a.reason ?? '—'], ['Read through', a.source ?? '—'], ['Notice', a.notice ?? '—']], { open: true, plain: false }));
  const s = a.sections ?? {};
  const id = s.identify?.identify;
  if (id) {
    const sanitize = ['blockErase', 'cryptoScramble', 'overwrite'].filter((k) => id.sanitize[k] === true);
    body.append(dataSection('IDENTIFY DEVICE (ACS-4 7.12.6, read only)', [
      ['Model', strShown(id.strings.model)], ['Serial', strShown(id.strings.serial)], ['Firmware', strShown(id.strings.firmware)],
      ['Accessible sectors', txt(id.capacity.accessibleSectors)], ['Logical / physical sector bytes', `${txt(id.sector.logicalBytes)} / ${txt(id.sector.physicalBytes)}`],
      ['Media', id.media.kind ?? `not reported (word 217 = ${id.media.rotationWord})`], ['Transport (word 222)', id.transport.valid ? `type ${id.transport.type}, major bits 0x${id.transport.majorBits.toString(16)}` : 'not valid'],
      ['WWN', txt(id.wwn)], ['Security state', id.security.secState ?? (id.security.supported ? '—' : 'not supported')],
      ['Sanitize (word 59)', sanitize.length ? sanitize.join(', ') : 'none reported'], ['SMART enabled', yn(id.features.smartEnabled)],
      ['GPL (READ LOG EXT)', yn(id.features.gpl)], ['Checksum (word 255)', id.checksum], ['Identify valid', yn(id.valid)],
    ], { open: true, plain: false, hex: s.identify.raw }));
  }
  if (s.smart?.status === 'reported') {
    const thr = new Map((s.thresholds?.thresholds ?? []).map((t) => [t.id, t.threshold]));
    const rows = [['Self-test in progress', yn(s.smart.selfTest.inProgress)], ['Self-test status (byte 363)', `0x${s.smart.selfTest.raw.toString(16).padStart(2, '0')}`], ['Offline status (byte 362)', `0x${s.smart.offlineStatus.raw.toString(16).padStart(2, '0')}`], ['Checksum', s.smart.checksum]];
    for (const at of s.smart.attributes) rows.push([`ID ${at.id}`, `${at.prefailure ? 'pre-failure' : 'old-age'} · flags 0x${at.flags.toString(16).padStart(4, '0')} · current ${at.current} · worst ${at.worst} · threshold ${thr.get(at.id) ?? '—'} · raw ${at.raw} (${at.rawHex})`]);
    body.append(dataSection('SMART attributes (raw values; vendor names not shown)', rows, { open: true, plain: false, hex: s.smart.raw }));
  } else if (s.smart) body.append(dataSection('SMART', [['Status', s.smart.status], ['Reason', s.smart.reason ?? '—']], { plain: false }));
  const errs = Object.entries(a.errors ?? {});
  if (errs.length) body.append(dataSection('Not read', errs.map(([k, v]) => [k, v]), { plain: false }));
}
async function queryAtaData() {
  const target = selected; if (!target?.id || !snapshotId) return;
  $('#capabilities').disabled = true; $('#capabilities-result').textContent = 'Reading SATA IDENTIFY, SMART and logs (read only)…';
  $('#capabilities-table')?.replaceChildren();
  try {
    const r = await fetch(`/api/ata?device=${encodeURIComponent(target.id)}&snapshot=${encodeURIComponent(snapshotId)}`, { headers: { 'X-Flash-Eraser-Request': 'ata' } });
    const data = await r.json(); if (!r.ok) throw Error(data.error || 'SATA read failed'); if (selected !== target) return;
    showDriveRead(data.ata, target);
  } catch (error) { if (selected === target) $('#capabilities-result').textContent = `SATA information unavailable: ${error.message}`; }
  finally { if (selected === target) $('#capabilities').disabled = false; }
}
// A SATA or SAS drive: its data, and the erase plan the server built from it.
function showDriveRead(a, target) {
  selectedCapabilities = { receivedAt: new Date().toISOString(), ...a };
  $('#capabilities-result').textContent = ataSummary(a);
  if ($('#capabilities-raw-wrap')) $('#capabilities-raw-wrap').hidden = true;
  renderAtaData(a, target);
  emitUi('fe:plan');
}
async function queryCapabilities(probe = false) {
  if (!selected?.id || !snapshotId) return;
  if (/^(sata|ata|sas|scsi)$/i.test(String(selected.bus ?? ''))) return queryAtaData();
  const target = selected; selectedCapabilities = null; $('#capabilities').disabled = true; $('#capabilities-result').textContent = probe ? 'Reading everything, probing vendor logs C0h–FFh…' : 'Reading NVMe Identify, features and log pages…';
  $('#capabilities-table')?.replaceChildren();
  try {
    const r = await fetch(`/api/nvme?device=${encodeURIComponent(target.id)}&snapshot=${encodeURIComponent(snapshotId)}${probe ? '&probe=1' : ''}`, { headers: { 'X-Flash-Eraser-Request': 'nvme' } });
    const data = await r.json(); if (!r.ok) throw Error(data.error || 'Inquiry failed'); if (selected !== target) return;
    // A SATA drive behind a USB adapter answers as a SATA drive.
    if (data.nvme?.ataErase !== undefined) return showDriveRead(data.nvme, target);
    const c = data.nvme; selectedCapabilities = { receivedAt: new Date().toISOString(), ...c };
    $('#capabilities-result').textContent = nvmeSummary(c);
    if ($('#capabilities-raw-wrap')) $('#capabilities-raw-wrap').hidden = false;
    if ($('#capabilities-table')) renderCapabilitiesVisual(c, $('#capabilities-table'));
    renderDriveData(c, target);
    emitUi('fe:plan');
  } catch (error) { if (selected === target) $('#capabilities-result').textContent = `NVMe information unavailable: ${error.message}`; }
  finally { if (selected === target) $('#capabilities').disabled = false; }
}
async function queryHealth() {
  if (!selected?.id || !snapshotId) return;
  const target = selected; selectedHealth = null; $('#health').disabled = true; $('#health-result').textContent = 'Querying device-reported health…';
  $('#health-table')?.replaceChildren();
  try {
    const r = await fetch(`/api/health?device=${encodeURIComponent(target.id)}&snapshot=${encodeURIComponent(snapshotId)}`, { headers: { 'X-Flash-Eraser-Request': 'health' } }); const data = await r.json();
    if (!r.ok) throw Error(data.error || 'Health query failed');
    if (selected !== target) return;
    const h = data.health;
    selectedHealth = { receivedAt: new Date().toISOString(), ...h };
    if (h.status === 'unavailable') $('#health-result').textContent = `Health data unavailable (${h.reason ?? 'no reason reported'}).`;
    else {
      const rows = [['Source', h.source], ['Status', h.status]];
      if (Number.isInteger(h.exitStatus) && h.exitStatus !== 0) rows.push(['Tool exit status', h.exitStatus]);
      if (h.reportedOverallHealth) rows.push(['Overall health', h.reportedOverallHealth]);
      if (h.temperatureCelsius != null) rows.push(['Temperature', `${h.temperatureCelsius} °C`]);
      if (h.powerOnHours != null) rows.push(['Power-on hours', h.powerOnHours]);
      if (h.wearPercent != null) rows.push(['Reported wear', `${h.wearPercent}%`]);
      if (h.mediaErrors != null) rows.push(['Reported media errors', h.mediaErrors]);
      if (h.unsafeShutdowns != null) rows.push(['Reported unsafe shutdowns', h.unsafeShutdowns]);
      if (h.criticalWarning != null) rows.push(['NVMe critical warning', h.criticalWarning]);
      if (h.readErrors != null) rows.push(['Reported read errors', h.readErrors]);
      if (h.writeErrors != null) rows.push(['Reported write errors', h.writeErrors]);
      $('#health-result').textContent = `${rows.map(([k, v]) => `${k}: ${v}`).join(' · ')}. ${h.notice}`;
      $('#health-table')?.append(renderKvTable(rows));
    }
  } catch (error) { if (selected === target) $('#health-result').textContent = `Health query unavailable: ${error.message}`; }
  finally { if (selected === target) $('#health').disabled = false; }
}
function initTabs() {
  if (typeof document.querySelectorAll !== 'function') return;
  const tabs = [...document.querySelectorAll('.tab-btn[role="tab"]')];
  const panels = [...document.querySelectorAll('.tab-panel[role="tabpanel"]')];
  if (!tabs.length) return;
  const activate = (tab) => {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute('aria-selected', on ? 'true' : 'false');
      t.tabIndex = on ? 0 : -1;
    }
    const targetId = tab.getAttribute('aria-controls');
    for (const p of panels) p.hidden = p.id !== targetId;
  };
  tabs.forEach((tab, idx) => {
    tab.addEventListener('click', () => activate(tab));
    tab.addEventListener('keydown', (e) => {
      let next = null;
      if (e.key === 'ArrowRight') next = tabs[(idx + 1) % tabs.length];
      else if (e.key === 'ArrowLeft') next = tabs[(idx - 1 + tabs.length) % tabs.length];
      else if (e.key === 'Home') next = tabs[0];
      else if (e.key === 'End') next = tabs[tabs.length - 1];
      if (next) { e.preventDefault(); activate(next); next.focus(); }
    });
  });
}
$('#refresh').addEventListener('click', refresh); $('#export').addEventListener('click', exportInventory); $('#readable-report').addEventListener('click', exportReadableInventory); $('#health').addEventListener('click', queryHealth); $('#capabilities').addEventListener('click', () => queryCapabilities(false)); initTabs(); refresh();

// ---- Full drive data viewer: every decoded section plus raw hex of every buffer ----
const NL = String.fromCharCode(10);
function hexDump(hex) {
  if (typeof hex !== 'string' || !hex) return '(no data)';
  const lines = [];
  for (let o = 0; o < hex.length / 2; o += 16) {
    const bytes = []; let text = '';
    for (let i = o; i < Math.min(o + 16, hex.length / 2); i++) {
      const b = parseInt(hex.slice(i * 2, i * 2 + 2), 16); bytes.push(hex.slice(i * 2, i * 2 + 2));
      text += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.';
    }
    lines.push(`${o.toString(16).padStart(4, '0')}  ${bytes.join(' ').padEnd(47)}  ${text}`);
  }
  return lines.join(NL);
}
// Thousands separators for counts and sizes (5 digits or more); never for IDs, codes, versions,
// serials or raw dwords, whose digits are not a quantity.
const NOT_A_COUNT = /(id|oui|eui|guid|serial|version|revision|firmware|code|dw\d*|fid|vid|crc|hash|uuid)$/i;
function groupDigits(key, value) {
  const last = String(key).split('.').pop().replace(/\[\d+\]$/, '');
  const s = typeof value === 'number' && Number.isSafeInteger(value) ? String(value) : typeof value === 'string' && /^\d+$/.test(value) ? value : null;
  if (s == null || s.length < 5 || NOT_A_COUNT.test(last)) return String(value);
  return s.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}
function flatten(value, prefix = '', rows = []) {
  if (value == null || typeof value !== 'object') { rows.push([prefix || 'value', value == null ? '—' : groupDigits(prefix, value)]); return rows; }
  if (Array.isArray(value)) {
    if (!value.length) rows.push([prefix, 'none']);
    else if (value.every(v => v == null || typeof v !== 'object')) rows.push([prefix, value.join(', ')]);
    else value.forEach((v, i) => rows.push([`${prefix}[${i}]`, Object.entries(v || {}).map(([k, x]) => `${k}: ${x && typeof x === 'object' ? JSON.stringify(x) : x}`).join(' · ')]));
    return rows;
  }
  for (const [k, v] of Object.entries(value)) flatten(v, prefix ? `${prefix}.${k}` : k, rows);
  return rows;
}
// Power states (Identify Controller descriptors) as a table a person can read. features: decoded Get
// Features (current), for the state the drive is in now and whether APST is on.
function powerStateTable(states, features) {
  const watts = (w) => w == null ? '—' : w >= 1 ? `${Math.round(w * 100) / 100} W` : `${Math.round(w * 10000) / 10} mW`;
  const time = (us) => !us ? 'instant' : us < 1000 ? `${us} µs` : `${Math.round(us / 100) / 10} ms`;
  const now = features?.['Power Management']?.powerState, apst = features?.['Autonomous Power State Transition']?.enabled;
  const ranks = [...new Set(states.map((s) => s.relativeRead?.throughput ?? 0))].sort((a, b) => a - b);
  const speed = (s) => { const i = ranks.indexOf(s.relativeRead?.throughput ?? 0); return ranks.length < 2 || i === 0 ? 'fastest' : `level ${i + 1} of ${ranks.length}`; };
  const extra = states.some((s) => s.idleWatts != null || s.activeWatts != null);
  const head = ['State', 'Type', 'Max power', 'Wake-up time', 'Entry time', 'Speed', ...(extra ? ['Idle power', 'Active power'] : [])];
  const rows = states.map((s) => [`PS${s.state}${s.state === now ? ' (now)' : ''}`, s.nonOperational ? 'Sleep' : 'Active', watts(s.maxWatts), time(s.exitLatencyUs), time(s.entryLatencyUs), speed(s), ...(extra ? [watts(s.idleWatts), watts(s.activeWatts)] : [])]);
  const act = states.filter((s) => !s.nonOperational), slp = states.filter((s) => s.nonOperational);
  const group = (list, name) => list.length ? `${list.length} ${name} (${list.map((s) => watts(s.maxWatts)).join(', ')})` : null;
  const summary = `${states.length} power state${states.length === 1 ? '' : 's'}: ${[group(act, 'active'), group(slp, 'sleep')].filter(Boolean).join(' and ')}.`
    + (Number.isInteger(now) ? ` Now in PS${now}.` : '') + (apst === true ? ' Automatic sleep (APST) is on.' : apst === false ? ' Automatic sleep (APST) is off.' : '');
  return { summary, head, rows };
}
function powerStateSection(states, features) {
  const t = powerStateTable(states, features), box = dataSection('Power states', [], { open: true, plain: false });
  const p = document.createElement('p'); p.className = 'erase-hint'; p.textContent = `${t.summary} Sleep states save power but take time to wake; lower speed levels trade performance for power.`;
  const table = document.createElement('table'); table.className = 'mtable';
  const tr = (cells, tag) => { const r = document.createElement('tr'); for (const c of cells) { const x = document.createElement(tag); x.textContent = c; r.append(x); } return r; };
  table.append(tr(t.head, 'th'), ...t.rows.map((r) => tr(r, 'td')));
  box.append(p, table);
  return box;
}
// Plain-language name for a code name like "sanicap.cryptoErase" or "PS[2].maxWatts".
function plainName(key) {
  const g = typeof FE_GLOSSARY !== 'undefined' ? FE_GLOSSARY : null;
  if (!g || typeof key !== 'string') return null;
  const parts = key.replace(/\[\d+\]/g, '').split('.').filter(Boolean);
  for (let i = 0; i < parts.length; i++) { const hit = g[parts.slice(i).join('.')]; if (hit) return hit; }
  return null;
}
function plainField(key, value, { code = true } = {}) {
  const hit = plainName(key);
  const row = document.createElement('div'); row.className = 'field';
  const a = document.createElement('span'), b = document.createElement('strong');
  a.textContent = display(hit ? hit[0] : key);
  if (hit && code) { const c = document.createElement('code'); c.textContent = display(key); a.append(c); }
  if (hit) a.title = hit[1];
  b.textContent = display(value ?? 'Unknown'); row.append(a, b); return row;
}
function dataSection(title, rows, { hex = null, open = false, plain = true } = {}) {
  const box = document.createElement('details'); box.className = 'datasection'; if (open) box.open = true;
  const head = document.createElement('summary'); head.textContent = title; box.append(head);
  if (rows.length) box.append(renderKvTable(rows, { plain }));
  if (hex !== null) {
    const raw = document.createElement('details'); raw.className = 'datasection';
    const rawHead = document.createElement('summary'); rawHead.textContent = 'Raw Hex Dump';
    const pre = document.createElement('pre'); pre.className = 'hexdump'; pre.textContent = hexDump(hex);
    raw.append(rawHead, pre); box.append(raw);
  }
  return box;
}
const LOG_TITLES = { smart: 'SMART / Health (02h)', error: 'Error Information (01h)', firmware: 'Firmware Slot (03h)', selfTest: 'Device Self-test (06h)', sanitize: 'Sanitize Status (81h)', supportedLogs: 'Supported Log Pages (00h)', commandEffects: 'Commands Supported and Effects (05h)', featureSupport: 'Feature Identifiers Supported (12h)' };
function renderDriveData(c, target) {
  const body = $('#drive-data-body'); if (!body) return;
  body.replaceChildren(); $('#drive-data').hidden = false; $('#export-dump').disabled = false; $('#probe-vendor').disabled = false;
  if ($('#drive-data-empty')) $('#drive-data-empty').hidden = true;
  $('#drive-data-title').textContent = `${target.shownModel || target.model || 'Drive'} · ${target.path || ''}`;
  body.append(storageSection(target));
  if (c.status !== 'reported') { body.append(dataSection('Not available', [['reason', c.reason ?? 'no reason reported']], { open: true })); return; }
  const ci = c.controllerInfo || {}, os = c.os || {};
  body.append(dataSection('Overview', [
    ['Controller family', ci.family ?? 'not identified'], ['Controller (PCI ID)', c.storageDriver?.hidesDrive ? `hidden by ${c.storageDriver.name}` : ci.pci?.model ? `${ci.pci.model} (${ci.pci.pciId})` : ci.pci?.pciId ?? '—'],
    ['Vendor (Identify VID)', ci.vendor], ['PCIe link', c.storageDriver?.hidesDrive ? `hidden by ${c.storageDriver.name}` : os.controller?.link ? `${os.controller.link.currentSpeed ?? '?'} x${os.controller.link.currentWidth ?? '?'} (max ${os.controller.link.maxSpeed ?? '?'} x${os.controller.link.maxWidth ?? '?'})` : '—'],
    ['Controller driver package', os.controller?.driver ? [os.controller.driver.service, os.controller.driver.version].filter(Boolean).join(' ') : '—'],
    ...(c.storageDriver ? [['Read through', `${c.storageDriver.route ?? 'no route'}${c.storageDriver.experimental ? ' (experimental: not yet proven on real hardware)' : ''}${c.storageDriver.reason ? `. ${c.storageDriver.reason}` : ''}`]] : []),
    ['Identity check', c.identity ? `${c.identity.result}${c.identity.field ? ` (${c.identity.field})` : ''}` : '—'],
    ['Access', `${c.access ?? '?'} via ${c.source}`], ['Vendor log probe', c.probeVendorLogs ? 'C0h–FFh probed' : 'listed logs only'],
  ], { open: true, plain: false }));
  const hw = c.hardware;
  if (hw) {
    const LIVE = { controllerModel: 'Controller', pciId: 'PCI ID', link: 'PCIe link now', linkMax: 'PCIe link max', linkDegraded: 'Link below max', driver: 'Driver', memory: 'Memory (DRAM / HMB)', capacityBytes: 'Capacity (bytes)', sectorSize: 'Sector size', formatsAvailable: 'Sector sizes available', namespaces: 'Namespace slots', nvmeVersion: 'NVMe version', firmware: 'Firmware', firmwareSlots: 'Firmware slots', writeCache: 'Write cache', powerStates: 'Power states', warningTemp: 'Warning temperature', criticalTemp: 'Critical temperature', encryptionCommands: 'Encryption/lock commands', nand: 'NAND flash' };
    body.append(dataSection('Hardware: what this drive reports', Object.entries(hw.live).map(([k, v]) => [LIVE[k] || k, v == null ? '—' : typeof v === 'boolean' ? (v ? 'yes' : 'no') : v]), { open: true, plain: false }));
    if (hw.controller) {
      const LABELS = hw.specLabels || {};
      const rows = Object.entries(hw.controller).filter(([k]) => k !== 'model').map(([k, v]) => [LABELS[k] || k, v && typeof v === 'object' ? `${v.value}  ·  source: ${v.source}` : v]);
      body.append(dataSection(`Hardware: ${hw.controller.model} published specs`, rows, { open: true, plain: false }));
    } else body.append(dataSection('Hardware: published specs', [['Controller', 'Not in the specs database yet']], { plain: false }));
  }
  if (c.tcg) {
    const t = c.tcg, rows = [['State', t.state], ['Summary', t.summary], ['Read through', t.source]];
    if (t.protocols) rows.push(['Security protocols', t.protocols.join(', ')]);
    if (t.discovery?.ssc) rows.push(['Security class (SSC)', t.discovery.ssc.join(', ') || 'none listed']);
    body.append(dataSection('Encryption and locking (TCG)', rows, { open: true, plain: false }));
    for (const f of t.discovery?.features ?? []) body.append(dataSection(`TCG feature ${f.code} ${f.name ?? ''}`.trim(), f.decoded ? flatten(f.decoded) : [['raw', f.rawHex ?? f.error]], { hex: f.rawHex ?? null }));
  }
  if (c.identifyController) body.append(dataSection('Identify Controller', flatten(c.identifyController), { hex: c.rawHex?.identifyController }));
  if (c.powerStates?.length) body.append(powerStateSection(c.powerStates, c.features));
  if (c.identifyNamespace) body.append(dataSection('Identify Namespace', flatten(c.identifyNamespace), { hex: c.rawHex?.identifyNamespace }));
  if (c.features) body.append(dataSection('Features (Get Features, current)', flatten(c.features), { hex: null }));
  for (const [name, log] of Object.entries(c.logs || {})) body.append(dataSection(`Log: ${LOG_TITLES[name] || name}`, flatten(log), { hex: c.rawHex?.logs?.[name] }));
  for (const [id, info] of Object.entries(c.vendorLogs || {})) body.append(dataSection(`Vendor log ${id} (${info.bytes} bytes, layout not public)`, [], { hex: c.rawHex?.vendorLogs?.[id] }));
  for (const [fid, hex] of Object.entries(c.rawHex?.features || {})) body.append(dataSection(`Feature ${fid} data`, [], { hex }));
  if (c.controllerInfo) body.append(dataSection('Controller add-on', flatten(c.controllerInfo)));
  if (os.status === 'reported') body.append(dataSection('Operating system view', flatten({ disk: os.disk, physical: os.physical, controller: os.controller, nvme: os.nvme })));
  const errs = Object.entries({ ...(c.errors || {}), ...(os.errors || {}) });
  body.append(dataSection(`Not read (${errs.length})`, errs.length ? errs : [['—', 'everything requested was read']]));
}
function exportDump() { if (selectedCapabilities) downloadJson('flash-eraser-drive-dump.json', { tool: { name: 'Flash Eraser', version: appVersion() }, notice: 'Raw read-only drive data. Contains serial numbers.', device: selected, data: selectedCapabilities }); }
$('#export-dump')?.addEventListener('click', exportDump);
$('#probe-vendor')?.addEventListener('click', () => queryCapabilities(true));
