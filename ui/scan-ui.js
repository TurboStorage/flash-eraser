// Media scan panel: start/stop a read-only scan of the selected drive and visualize it live.
// Uses app.js globals (selected, snapshotId, display) and the fe:select event.
// Charts follow the app's validated palette on #1a1a19: the sector map's latency view is one blue
// ramp (dark = fast, light = slow; ordinal steps 600 -> 100), content uses categorical slots 1-4
// in fixed order, status colors are reserved (unreadable = critical, mismatch = serious, changed
// since a saved scan = warning outline) and always carry an icon and a label in the legend.
(() => {
  const q = (s) => document.querySelector(s), H = { 'X-Flash-Eraser-Request': 'scan' }, NS = 'http://www.w3.org/2000/svg';
  const RAMP = ['#184f95', '#256abf', '#3987e5', '#6da7ec', '#9ec5f4', '#cde2fb'];
  const BUCKETS = ['≤ 5 ms', '≤ 20 ms', '≤ 50 ms', '≤ 150 ms', '≤ 500 ms', '> 500 ms'], LIMITS = [5, 20, 50, 150, 500];
  const CONTENT = [{ bit: 4, label: 'Data', color: '#3987e5' }, { bit: 2, label: 'All 0xFF', color: '#d95926' }, { bit: 1, label: 'All zeros', color: '#199e70' }];
  const MIXED = '#c98500', S = { crit: '#d03b3b', serious: '#ec835a', warn: '#fab219', unread: '#2c2c2a', surface: '#1a1a19', axis: '#c3c2b7', grid: '#ffffff1a', text: '#f0efec', muted: '#a8a69c' };
  let scanStartT = null, scanEndT = null, modes = [], modeId = 'fingerprint';
  let scanId = null, poll = null, last = null, view = 'latency', changedCells = null, compareNote = '';
  const el = (name, attrs = {}, parent = null) => { const e = document.createElementNS(NS, name); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); if (parent) parent.append(e); return e; };
  const gb = (n) => (n / 1e9).toFixed(n >= 1e11 ? 0 : 1);
  const bucketOf = (lat10) => { const ms = lat10 / 10; let b = 0; while (b < 5 && ms > LIMITS[b]) b++; return b; };
  const session = () => window.flashEraserSession.headers();

  function setButtons() {
    const running = Boolean(scanId) && ['waiting', 'running'].includes(last?.state);
    q('#scan-start').disabled = !selected?.id || !snapshotId || running;
    q('#scan-stop').disabled = !running;
    q('#scan-report').disabled = !last || !['done', 'stopped', 'failed'].includes(last.state) || !last.result;
    q('#scan-section').hidden = !selected;
    q('#scan-title').textContent = selected ? display(selected.shownModel || selected.model || selected.path || '') : '';
    const e = q('#scan-expect').value; q('#scan-pattern').hidden = e !== 'pattern'; q('#scan-seed').hidden = e !== 'seed';
  }

  async function start() {
    if (!selected?.id || !snapshotId) return;
    const expect = q('#scan-expect').value;
    const body = { snapshot: snapshotId, device: selected.id, mode: modeId, expect, hash: q('#scan-hash').checked, threads: Number(q('#scan-threads').value), samples: Number(q('#scan-samples').value) || 0, chunkMiB: Number(q('#scan-chunk').value), reread: q('#scan-reread').checked, ...(expect === 'pattern' ? { pattern: q('#scan-pattern').value.trim() } : {}), ...(expect === 'seed' ? { seed: q('#scan-seed').value.trim() } : {}) };
    q('#scan-status').textContent = 'Starting…'; changedCells = null; compareNote = '';
    try {
      const r = await fetch('/api/scan', { method: 'POST', headers: { ...H, 'Content-Type': 'application/json', ...(await session()) }, body: JSON.stringify(body) });
      const d = await r.json();
      if (!r.ok) throw Error(d.error || `HTTP ${r.status}`);
      scanId = d.id; last = { state: 'waiting' }; scanStartT = Date.now(); scanEndT = null;
      // Temperature and speed come from the live drive monitor on the same drive.
      if (window.flashEraserMonitor && !window.flashEraserMonitor.running()) window.flashEraserMonitor.start();
      q('#scan-status').textContent = d.waitingFor ? 'Approve the Windows administrator prompt (UAC) to start the scan. It only reads.' : 'Scanning (test image).';
      clearInterval(poll); poll = setInterval(follow, 1000); follow();
    } catch (e) { q('#scan-status').textContent = `Not started: ${display(e.message)}`; }
    setButtons();
  }
  async function stop() { if (scanId) { const r = await fetch(`/api/scan/stop?id=${encodeURIComponent(scanId)}`, { method: 'POST', headers: { ...H, ...await session() } }); q('#scan-status').textContent = r.ok ? 'Stopping after the current chunk…' : (await r.json().catch(() => ({}))).error ?? 'The scan did not stop.'; } }
  async function follow() {
    if (!scanId) return;
    let d; try { d = await (await fetch(`/api/scan?id=${encodeURIComponent(scanId)}`, { headers: H })).json(); } catch { return; }
    last = d;
    if (!['waiting', 'running'].includes(d.state)) { clearInterval(poll); poll = null; if (!scanEndT) scanEndT = Date.now(); }
    const L = d.live;
    q('#scan-status').textContent = d.state === 'waiting' ? 'Waiting for the administrator prompt (UAC)…'
      : d.state === 'running' ? `Scanning${d.image ? ' (test image)' : ''}: ${L ? `${Math.floor((100 * L.verified) / Math.max(1, L.of))}%` : ''}`
      : d.result?.result ?? (d.state === 'failed' ? 'Scan failed.' : '');
    render(); setButtons();
  }

  function tile(label, value, sub = '', status = null) {
    const t = document.createElement('div'); t.className = 'mtile';
    const a = document.createElement('span'); a.textContent = label; const b = document.createElement('strong'); b.textContent = value; t.append(a, b);
    if (status) { const s = document.createElement('em'); s.className = `mstatus ${status.level}`; s.textContent = `${status.icon} ${status.text}`; t.append(s); }
    if (sub) { const c = document.createElement('small'); c.textContent = sub; t.append(c); }
    return t;
  }
  function renderTiles(d) {
    const L = d.live, box = q('#scan-tiles'); box.replaceChildren(); if (!L) return;
    const pct = L.of ? (100 * L.verified) / L.of : 0, secs = (Date.parse(d.finishedAt ?? new Date().toISOString()) - Date.parse(d.startedAt)) / 1000;
    const avg = secs > 0 ? L.verified / 1e6 / secs : 0, eta = d.state === 'running' && L.mbps > 0 ? (L.of - L.verified) / 1e6 / L.mbps : null;
    const mmss = (s) => `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
    box.append(tile('GB read', `${gb(L.verified)} GB`, `${pct.toFixed(1)}% of ${gb(L.of)} GB${d.options?.samples ? ' (sampled)' : ''}`),
      d.state === 'running' ? tile('Speed', `${Math.round(L.mbps ?? 0)} MB/s`, 'now') : tile('Average speed', `${Math.round(L.mbps ?? avg)} MB/s`, 'over the whole scan'),
      tile('Unreadable sectors', String(L.bad ?? 0), '', (L.bad ?? 0) > 0 ? { level: 'critical', icon: '⛔', text: 'read errors' } : { level: 'good', icon: '✔', text: 'none' }),
      ...(d.expect !== 'none' ? [tile('Content check', String(L.mismatch ?? 0), `4 KiB blocks not holding the expected ${d.expect}`, (L.mismatch ?? 0) > 0 ? { level: 'serious', icon: '⚠', text: 'mismatches' } : { level: 'good', icon: '✔', text: 'all match so far' })] : []),
      ...monitorTiles(),
      tile('Time', mmss(secs), eta != null ? `about ${mmss(eta)} left` : d.state === 'running' ? '' : d.state));
  }

  // Monitor samples taken while this scan ran (temperature, read speed, throttle counters).
  function scanSamples() {
    const m = window.flashEraserMonitor; if (!m || !scanStartT) return [];
    return m.samples().filter((s) => s.t >= scanStartT - 2000 && (!scanEndT || s.t <= scanEndT + 2000));
  }
  function monitorTiles() {
    const s = scanSamples(), meta = window.flashEraserMonitor?.meta?.() ?? null; if (!s.length) return [tile('Temperature', '—', window.flashEraserMonitor ? 'waiting for the drive monitor' : 'monitor unavailable')];
    const temps = s.map((x) => x.temperatureC).filter((v) => v != null), now = temps.at(-1) ?? null, peak = temps.length ? Math.max(...temps) : null;
    const w = meta?.warningC, c = meta?.criticalC;
    const st = peak == null ? null : c != null && peak >= c ? { level: 'critical', icon: '⛔', text: 'reached critical' } : w != null && peak >= w ? { level: 'warning', icon: '⚠', text: 'reached warning' } : { level: 'good', icon: '✔', text: 'below warning' };
    const out = [tile('Temperature', now == null ? '—' : `${now} °C`, `peak ${peak ?? '—'} °C${w != null ? ` · warning ${w} °C` : ''}`, st)];
    const f = s[0], l = s.at(-1), thr = (k) => (f?.[k] != null && l?.[k] != null ? l[k] - f[k] : null);
    const t = (thr('throttle1Seconds') ?? 0) + (thr('throttle2Seconds') ?? 0);
    if (thr('throttle1Seconds') != null) out.push(tile('Throttling', `${t} s`, 'during this scan', t > 0 ? { level: 'serious', icon: '⚠', text: 'the drive slowed itself' } : { level: 'good', icon: '✔', text: 'none' }));
    return out;
  }
  // One time-series chart (single series, so the title names it; reference lines for limits).
  function timeChart(svg, pts, { color, unit, refs = [], yMinFloor = 0 }) {
    svg.replaceChildren(); const W = svg.clientWidth || 600, Hh = 150, Lm = 46, R = 96, T = 10, B = 22, pw = W - Lm - R, ph = Hh - T - B; svg.setAttribute('viewBox', `0 0 ${W} ${Hh}`);
    el('rect', { x: Lm, y: T, width: pw, height: ph, fill: S.surface, rx: 3 }, svg);
    if (!pts.length) { const t = el('text', { x: Lm + pw / 2, y: T + ph / 2, 'text-anchor': 'middle', fill: S.muted, 'font-size': 11 }, svg); t.textContent = 'No samples yet'; return; }
    const t0 = pts[0][0], t1 = Math.max(pts.at(-1)[0], t0 + 30000), vals = pts.map((p) => p[1]).concat(refs.map((r) => r.value).filter((v) => v != null));
    const yMin = Math.max(yMinFloor, Math.floor((Math.min(...vals) - 5) / 5) * 5), yMax = Math.max(yMin + 10, Math.max(...vals) * 1.08);
    const x = (t) => Lm + ((t - t0) / (t1 - t0)) * pw, y = (v) => T + ph - ((v - yMin) / (yMax - yMin)) * ph;
    for (let k = 0; k <= 3; k++) { const v = yMin + ((yMax - yMin) * k) / 3; el('line', { x1: Lm, x2: Lm + pw, y1: y(v), y2: y(v), stroke: S.grid }, svg); const tx = el('text', { x: Lm - 6, y: y(v) + 3, 'text-anchor': 'end', fill: S.muted, 'font-size': 10 }, svg); tx.textContent = Math.round(v); }
    for (let k = 0; k <= 3; k++) { const t = t0 + ((t1 - t0) * k) / 3, sec = Math.round((t - t0) / 1000), tx = el('text', { x: x(t), y: Hh - 5, 'text-anchor': k === 0 ? 'start' : k === 3 ? 'end' : 'middle', fill: S.muted, 'font-size': 10 }, svg); tx.textContent = sec >= 60 ? `${Math.floor(sec / 60)} min ${sec % 60} s` : `${sec} s`; }
    for (const r of refs) if (r.value != null && r.value <= yMax && r.value >= yMin) { el('line', { x1: Lm, x2: Lm + pw, y1: y(r.value), y2: y(r.value), stroke: r.color, 'stroke-width': 1.5, 'stroke-dasharray': '5 4' }, svg); const tx = el('text', { x: Lm + pw + 6, y: y(r.value) + 3, fill: S.text, 'font-size': 10 }, svg); tx.textContent = r.label; }
    if (pts.length > 1) el('polyline', { points: pts.map((p) => `${x(p[0]).toFixed(1)},${y(p[1]).toFixed(1)}`).join(' '), fill: 'none', stroke: color, 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }, svg);
    const lp = pts.at(-1); el('circle', { cx: x(lp[0]), cy: y(lp[1]), r: 4, fill: color, stroke: S.surface, 'stroke-width': 2 }, svg);
    const lt = el('text', { x: x(lp[0]) + 8, y: y(lp[1]) + 3, fill: S.text, 'font-size': 10 }, svg); lt.textContent = `${Math.round(lp[1])} ${unit}`;
  }
  function drawMonitorCharts() {
    const s = scanSamples(), meta = window.flashEraserMonitor?.meta?.() ?? null;
    timeChart(q('#scan-temp'), s.filter((p) => p.temperatureC != null).map((p) => [p.t, p.temperatureC]), { color: '#199e70', unit: '°C', yMinFloor: 0,
      refs: [{ value: meta?.warningC ?? null, color: S.warn, label: `⚠ warning ${meta?.warningC ?? ''}` }, { value: meta?.criticalC ?? null, color: S.crit, label: `⛔ critical ${meta?.criticalC ?? ''}` }] });
    timeChart(q('#scan-rate'), s.filter((p) => p.readBps != null).map((p) => [p.t, p.readBps / 1e6]), { color: '#d95926', unit: 'MB/s' });
  }

  // Sector map: canvas grid, one cell per 1/N of the span; 2 px surface gaps between cells.
  function cellColor(L, i) {
    if (L.cbad?.[i] > 0) return S.crit;
    if (view === 'content') { const ct = L.ct?.[i] ?? 0; if (!ct) return S.unread; const one = CONTENT.find((c) => c.bit === ct); return one ? one.color : MIXED; }
    if (L.cmm?.[i] > 0) return S.serious;
    const lat = L.lat?.[i] ?? -1; return lat < 0 ? S.unread : RAMP[bucketOf(lat)];
  }
  function drawMap(d) {
    const cv = q('#scan-map'), L = d.live; const n = L?.lat?.length ?? 0;
    const w = cv.clientWidth || 600, cols = 64, rows = n ? Math.ceil(n / cols) : 32, gap = 2, cs = Math.max(3, (w - gap) / cols - gap), h = rows * (cs + gap) + gap;
    const dpr = window.devicePixelRatio || 1; cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr); cv.style.height = `${h}px`;
    const g = cv.getContext('2d'); g.scale(dpr, dpr); g.fillStyle = S.surface; g.fillRect(0, 0, w, h);
    cv._geom = { cols, cs, gap, n };
    for (let i = 0; i < (n || cols * rows); i++) {
      const x = gap + (i % cols) * (cs + gap), y = gap + Math.floor(i / cols) * (cs + gap);
      g.fillStyle = n ? cellColor(L, i) : S.unread; g.beginPath(); g.roundRect ? g.roundRect(x, y, cs, cs, 1.5) : g.rect(x, y, cs, cs); g.fill();
    }
    // Changed since a saved scan: one frame per run of changed cells in a row, drawn in the gaps so cell colors stay visible.
    if (changedCells?.size) {
      g.strokeStyle = S.warn; g.lineWidth = 1;
      for (let row = 0; row < rows; row++) {
        let runStart = null;
        for (let col = 0; col <= cols; col++) {
          const on = col < cols && changedCells.has(row * cols + col);
          if (on && runStart === null) runStart = col;
          if (!on && runStart !== null) { const x0 = gap + runStart * (cs + gap) - gap / 2, y0 = gap + row * (cs + gap) - gap / 2; g.strokeRect(x0, y0, (col - runStart) * (cs + gap), cs + gap); runStart = null; }
        }
      }
    }
  }
  function legend() {
    const box = q('#scan-legend'); box.replaceChildren();
    const item = (color, label, outline = false) => { const s = document.createElement('span'); const i = document.createElement('i'); i.style.background = outline ? 'transparent' : color; if (outline) i.style.outline = `1.5px solid ${color}`; s.append(i, label); box.append(s); };
    if (view === 'latency') BUCKETS.forEach((b, k) => item(RAMP[k], `slowest read ${b}`));
    else { CONTENT.forEach((c) => item(c.color, c.label)); item(MIXED, 'Mixed'); }
    item(S.crit, '⛔ unreadable sector'); if (view === 'latency' && last?.expect !== 'none') item(S.serious, '⚠ content mismatch');
    item(S.unread, 'not read yet'); if (changedCells) item(S.warn, '⚠ changed since the saved scan', true);
  }
  function mapTooltip(ev) {
    const cv = q('#scan-map'), tip = q('#scan-tooltip'), gm = cv._geom, L = last?.live;
    if (!gm?.n || !L) { tip.hidden = true; return; }
    const r = cv.getBoundingClientRect(), col = Math.floor((ev.clientX - r.left - gm.gap) / (gm.cs + gm.gap)), row = Math.floor((ev.clientY - r.top - gm.gap) / (gm.cs + gm.gap)), i = row * gm.cols + col;
    if (col < 0 || col >= gm.cols || i < 0 || i >= gm.n) { tip.hidden = true; return; }
    const span = L.of / gm.n, from = (last.offset ?? 0) + i * span, lat = L.lat[i], ct = L.ct?.[i] ?? 0;
    const rows = [['Range', `${gb(from)}–${gb(from + span)} GB`], ['Slowest read', lat < 0 ? 'not read yet' : `${(lat / 10).toFixed(1)} ms`], ['Content', !ct ? '—' : CONTENT.filter((c) => ct & c.bit).map((c) => c.label).join(' + ')]];
    if (L.cbad?.[i]) rows.push(['⛔ Unreadable', `${L.cbad[i]} sector(s)`]); if (L.cmm?.[i]) rows.push(['⚠ Mismatch', `${L.cmm[i]} block(s)`]); if (changedCells?.has(i)) rows.push(['⚠ Changed', 'since the saved scan']);
    tip.replaceChildren(...rows.map(([k, v]) => { const dv = document.createElement('div'); const a = document.createElement('span'); a.textContent = k; const b = document.createElement('b'); b.textContent = v; dv.append(a, b); return dv; }));
    const box = q('#scan-charts').getBoundingClientRect(); tip.hidden = false;
    tip.style.left = `${Math.min(ev.clientX - box.left + 14, box.width - 190)}px`; tip.style.top = `${ev.clientY - box.top + 14}px`;
  }

  // Speed against position: one series, so no legend box; the title names it. Crosshair on hover.
  function drawSpeed(d) {
    const svg = q('#scan-speed'); svg.replaceChildren(); const tp = d.live?.tp ?? [], of = d.live?.of ?? 0, off = d.offset ?? 0;
    const W = svg.clientWidth || 600, Hh = 170, Lm = 46, R = 12, T = 10, B = 24, pw = W - Lm - R, ph = Hh - T - B; svg.setAttribute('viewBox', `0 0 ${W} ${Hh}`);
    el('rect', { x: Lm, y: T, width: pw, height: ph, fill: S.surface, rx: 3 }, svg);
    const yMax = Math.max(100, ...tp.map((p) => p[1])) * 1.1, x = (pos) => Lm + (of ? ((pos - off) / of) * pw : 0), y = (v) => T + ph - (v / yMax) * ph;
    for (let k = 0; k <= 4; k++) { const v = (yMax * k) / 4; el('line', { x1: Lm, x2: Lm + pw, y1: y(v), y2: y(v), stroke: S.grid }, svg); const t = el('text', { x: Lm - 6, y: y(v) + 3, 'text-anchor': 'end', fill: S.muted, 'font-size': 10 }, svg); t.textContent = Math.round(v); }
    for (let k = 0; k <= 4; k++) { const pos = off + (of * k) / 4, t = el('text', { x: x(pos), y: Hh - 6, 'text-anchor': k === 0 ? 'start' : k === 4 ? 'end' : 'middle', fill: S.muted, 'font-size': 10 }, svg); t.textContent = `${gb(pos)} GB`; }
    if (tp.length > 1) el('polyline', { points: tp.map((p) => `${x(p[0]).toFixed(1)},${y(p[1]).toFixed(1)}`).join(' '), fill: 'none', stroke: '#3987e5', 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }, svg);
    svg._speed = { tp, x, y, Lm, pw };
    // The hover read-out is mouse only; the label carries the range for screen readers.
    const v = tp.map((p) => p[1]);
    svg.setAttribute('aria-label', `Read speed in megabytes per second against position on the drive: ${v.length ? `${Math.round(Math.min(...v))} to ${Math.round(Math.max(...v))} MB/s over ${gb(of)} GB` : 'no data yet'}.`);
  }
  function speedTooltip(ev) {
    const svg = q('#scan-speed'), sp = svg._speed, tip = q('#scan-tooltip'); if (!sp?.tp?.length) { tip.hidden = true; return; }
    const r = svg.getBoundingClientRect(), mx = ((ev.clientX - r.left) / r.width) * (svg.viewBox.baseVal.width || r.width);
    let best = sp.tp[0]; for (const p of sp.tp) if (Math.abs(sp.x(p[0]) - mx) < Math.abs(sp.x(best[0]) - mx)) best = p;
    svg.querySelectorAll('.xh').forEach((n) => n.remove());
    el('line', { class: 'xh', x1: sp.x(best[0]), x2: sp.x(best[0]), y1: 10, y2: 146, stroke: S.axis, 'stroke-dasharray': '3 3' }, svg);
    el('circle', { class: 'xh', cx: sp.x(best[0]), cy: sp.y(best[1]), r: 4, fill: '#3987e5', stroke: S.surface, 'stroke-width': 2 }, svg);
    tip.replaceChildren(...[['Position', `${gb(best[0])} GB`], ['Read speed', `${best[1]} MB/s`]].map(([k, v]) => { const dv = document.createElement('div'); const a = document.createElement('span'); a.textContent = k; const b = document.createElement('b'); b.textContent = v; dv.append(a, b); return dv; }));
    const box = q('#scan-charts').getBoundingClientRect(); tip.hidden = false; tip.style.left = `${Math.min(ev.clientX - box.left + 14, box.width - 190)}px`; tip.style.top = `${ev.clientY - box.top + 14}px`;
  }
  // Latency histogram: horizontal bars in the map's ramp, with count and share labels (doubles as the map legend).
  function drawHistogram(d) {
    const box = q('#scan-hist'); box.replaceChildren(); const b = d.live?.buckets ?? [], total = b.reduce((a, v) => a + v, 0) || 1, max = Math.max(1, ...b);
    BUCKETS.forEach((label, k) => {
      const row = document.createElement('div'); row.className = 'shist-row';
      const name = document.createElement('span'); name.textContent = label;
      const track = document.createElement('div'); track.className = 'shist-track'; const bar = document.createElement('i'); bar.style.width = `${b[k] ? Math.max(0.6, (100 * b[k]) / max) : 0}%`; bar.style.background = RAMP[k]; track.append(bar);
      const val = document.createElement('b'); val.textContent = `${(b[k] ?? 0).toLocaleString()} · ${((100 * (b[k] ?? 0)) / total).toFixed(b[k] && (100 * b[k]) / total < 0.1 ? 3 : 1)}%`;
      row.append(name, track, val); box.append(row);
    });
  }
  // What the drive holds: one stacked bar with direct labels; 2 px surface gaps between segments.
  function drawContent(d) {
    const L = d.live, box = q('#scan-content'); box.replaceChildren(); if (!L) return;
    const parts = [['Data', L.data, '#3987e5'], ['All 0xFF', L.ff, '#d95926'], ['All zeros', L.zero, '#199e70']], total = parts.reduce((a, p) => a + (p[1] ?? 0), 0);
    if (!total) return;
    const bar = document.createElement('div'); bar.className = 'scontent-bar';
    const labels = document.createElement('div'); labels.className = 'scontent-labels';
    for (const [label, v, color] of parts) {
      if (!v) continue; const share = (100 * v) / total;
      const seg = document.createElement('i'); seg.style.flex = `${share} 0 0`; seg.style.background = color; seg.title = `${label}: ${share.toFixed(1)}%`; bar.append(seg);
      const l = document.createElement('span'); const sw = document.createElement('em'); sw.style.background = color; l.append(sw, `${label} ${share.toFixed(1)}%`); labels.append(l);
    }
    box.append(bar, labels);
  }
  function drawLists(d) {
    const box = q('#scan-lists'); box.replaceChildren();
    const sec = (title, items) => { if (!items?.length) return; const det = document.createElement('details'); det.className = 'datasection'; const s = document.createElement('summary'); s.textContent = title; const ul = document.createElement('ul'); ul.className = 'slist'; for (const it of items) { const li = document.createElement('li'); li.textContent = it; ul.append(li); } det.append(s, ul); box.append(det); };
    sec(`⛔ Unreadable sectors (${d.badSectors?.length ?? 0} listed)`, d.badSectors?.map((lba) => `LBA ${lba}`));
    sec(`⚠ First content mismatches`, d.firstMismatches?.map((o) => `byte offset ${o.toLocaleString()} (${gb(o)} GB)`));
    sec('Slowest reads', d.slowest?.map(([o, ms]) => `${ms} ms at ${gb(o)} GB`));
    if (d.sha256) sec('Fingerprint (SHA-256)', [`whole span: ${d.sha256}`, `${d.regionHashes?.length ?? 0} region hashes (1 GiB each) in the downloaded report`]);
  }
  // Text alternative to the canvas map: one row per run of neighbouring cells that read
  // alike (latency step, content, unreadable, mismatch, changed). Built once the scan has ended, not
  // on every progress tick.
  function drawMapTable(d) {
    const table = q('#scan-map-table'); table.replaceChildren();
    const L = d.live, n = L?.lat?.length ?? 0;
    if (!n || ['waiting', 'running'].includes(d.state)) return;
    const span = L.of / n, off = d.offset ?? 0, changed = Boolean(changedCells?.size);
    const key = (i) => { const lat = L.lat[i] ?? -1; return [lat < 0 ? -1 : bucketOf(lat), L.ct?.[i] ?? 0, (L.cbad?.[i] ?? 0) > 0, (L.cmm?.[i] ?? 0) > 0, changed && changedCells.has(i)].join(); };
    const tr = (cells, tag) => { const r = document.createElement('tr'); for (const c of cells) { const x = document.createElement(tag); x.textContent = c; r.append(x); } return r; };
    const thead = document.createElement('thead'), tbody = document.createElement('tbody');
    thead.append(tr(['Range (GB)', 'Map cells', 'Slowest read', 'Content', 'Unreadable sectors', 'Content mismatches', ...(changed ? ['Changed since the saved scan'] : [])], 'th'));
    for (let a = 0; a < n;) {
      const k = key(a); let b = a; while (b + 1 < n && key(b + 1) === k) b++;
      let worst = -1, bad = 0, mm = 0; for (let i = a; i <= b; i++) { worst = Math.max(worst, L.lat[i] ?? -1); bad += L.cbad?.[i] ?? 0; mm += L.cmm?.[i] ?? 0; }
      const ct = L.ct?.[a] ?? 0;
      tbody.append(tr([`${gb(off + a * span)}–${gb(off + (b + 1) * span)}`, a === b ? `${a + 1}` : `${a + 1}–${b + 1}`, worst < 0 ? 'not read yet' : `${(worst / 10).toFixed(1)} ms`,
        !ct ? '—' : CONTENT.filter((c) => ct & c.bit).map((c) => c.label).join(' + '), String(bad), String(mm), ...(changed ? [changedCells.has(a) ? 'yes' : 'no'] : [])], 'td'));
      a = b + 1;
    }
    table.append(thead, tbody);
  }
  function render() {
    const d = last; q('#scan-viz').setAttribute('aria-busy', ['waiting', 'running'].includes(d?.state) ? 'true' : 'false');
    if (!d || !d.live?.of) { q('#scan-viz').hidden = true; return; }
    q('#scan-viz').hidden = false; renderTiles(d); drawMap(d); legend(); drawMonitorCharts(); drawSpeed(d); drawHistogram(d); drawContent(d); drawLists(d); drawMapTable(d);
    q('#scan-compare-note').textContent = compareNote;
  }

  // Compare with a saved report: changed 1 GiB regions are outlined on the map.
  async function compare(file) {
    if (!file || !last?.regionHashes?.length) { compareNote = 'Finish a scan with the fingerprint on first.'; render(); return; }
    let old; try { old = JSON.parse(await file.text()); } catch { compareNote = 'That file is not a Flash Eraser scan report.'; render(); return; }
    const a = old.raw?.RegionHashes, b = last.regionHashes;
    if (!a?.length || a.length !== b.length || (old.raw.offset ?? 0) !== (last.offset ?? 0)) { compareNote = 'The saved scan covers a different span; it cannot be compared.'; render(); return; }
    const changed = a.map((h, i) => (h === b[i] ? null : i)).filter((i) => i !== null), n = last.live.lat.length, region = 2 ** 30, span = last.live.of / n;
    changedCells = new Set();
    for (const r of changed) for (let i = Math.floor((r * region) / span); i <= Math.min(n - 1, Math.floor(((r + 1) * region - 1) / span)); i++) changedCells.add(i);
    compareNote = changed.length ? `⚠ ${changed.length} of ${a.length} regions changed since the saved scan (${old.finishedAt ?? 'unknown date'}); outlined on the map.` : `✔ Identical to the saved scan (${old.finishedAt ?? 'unknown date'}): every region hash matches.`;
    if (!changed.length) changedCells = null;
    render();
  }
  async function report() {
    if (!scanId) return; const r = await fetch(`/api/scan/report?id=${encodeURIComponent(scanId)}`, { headers: H }); if (!r.ok) return;
    const url = URL.createObjectURL(await r.blob()), a = document.createElement('a'); a.href = url; a.download = `flash-eraser-scan-${(last.device?.serial || 'drive').replace(/[^\w.-]/g, '_')}.json`; a.click(); setTimeout(() => URL.revokeObjectURL(url), 0);
  }

  // Mode cards: what each mode is for, with pros and cons; choosing one sets the options below.
  function applyMode(m) {
    modeId = m.id; q('#scan-threads').value = String(m.threads); q('#scan-samples').value = String(m.samples); q('#scan-reread').checked = m.reread; q('#scan-hash').checked = m.hash;
    if (m.id === 'verify') { if (q('#scan-expect').value === 'none') q('#scan-expect').value = 'zeros'; } else q('#scan-expect').value = m.expect;
    renderModes(); setButtons();
  }
  function renderModes() {
    const box = q('#scan-modes'); box.replaceChildren();
    for (const m of modes) {
      const card = document.createElement('label'); card.className = `scan-mode${m.id === modeId ? ' on' : ''}`;
      const r = document.createElement('input'); r.type = 'radio'; r.name = 'scan-mode'; r.value = m.id; r.checked = m.id === modeId; r.addEventListener('change', () => applyMode(m));
      const h = document.createElement('strong'); h.textContent = m.name;
      const sm = document.createElement('small'); sm.textContent = m.summary;
      const ul = document.createElement('ul');
      for (const p of m.pros) { const li = document.createElement('li'); li.className = 'pro'; li.textContent = `✔ ${p}`; ul.append(li); }
      for (const c of m.cons) { const li = document.createElement('li'); li.className = 'con'; li.textContent = `✖ ${c}`; ul.append(li); }
      const body = document.createElement('span'); body.append(h, sm, ul); card.append(r, body); box.append(card);
    }
  }
  fetch('/api/scan/modes', { headers: H }).then((r) => r.json()).then((d) => { modes = d.modes ?? []; const m = modes.find((x) => x.id === modeId); if (m) applyMode(m); else renderModes(); }).catch(() => {});
  q('#scan-start').addEventListener('click', start); q('#scan-stop').addEventListener('click', stop); q('#scan-report').addEventListener('click', report);
  q('#scan-expect').addEventListener('change', setButtons);
  q('#scan-compare').addEventListener('change', (ev) => compare(ev.target.files?.[0]));
  q('#scan-view').addEventListener('change', (ev) => { view = ev.target.value; render(); });
  q('#scan-map').addEventListener('mousemove', mapTooltip); q('#scan-map').addEventListener('mouseleave', () => { q('#scan-tooltip').hidden = true; });
  q('#scan-speed').addEventListener('mousemove', speedTooltip); q('#scan-speed').addEventListener('mouseleave', () => { q('#scan-tooltip').hidden = true; q('#scan-speed').querySelectorAll('.xh').forEach((n) => n.remove()); });
  window.addEventListener('resize', () => { if (last) render(); });
  document.addEventListener('fe:select', () => { if (!poll) { last = null; scanId = null; changedCells = null; compareNote = ''; q('#scan-status').textContent = ''; render(); } setTimeout(setButtons, 0); });
  window.flashEraserScan = { state: () => last };
  setButtons(); render();
})();
