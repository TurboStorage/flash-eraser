// Live drive monitor panel: temperature and read/write speed for the selected drive.
// Uses app.js globals (selected, snapshotId, display). Read only: /api/monitor streams samples.
// Two stacked charts share one time axis (never a dual-axis chart); hover moves a crosshair
// across both. Colors: dark-surface categorical slots validated with the dataviz validator
// (write #3987e5, read #d95926 on #1a1a19), temperature in slot 3 (#199e70), status colors for
// the drive's warning (#fab219) and critical (#d03b3b) limits and throttling (#ec835a).
(() => {
  const NS = 'http://www.w3.org/2000/svg';
  const C = { temp: '#199e70', write: '#3987e5', read: '#d95926', warn: '#fab219', crit: '#d03b3b', throttle: '#ec835a', grid: '#ffffff1a', axis: '#c3c2b7', text: '#f0efec', muted: '#a8a69c' };
  const q = (s) => document.querySelector(s);
  let samples = [], meta = null, controller = null, startAt = null, hoverT = null, windowMin = 10;
  const mbs = (bps) => (bps == null ? null : bps / 1e6);
  const fmt = (v, d = 0) => (v == null || !Number.isFinite(v) ? '—' : v.toLocaleString(undefined, { maximumFractionDigits: d, minimumFractionDigits: d }));
  const el = (name, attrs = {}, parent = null) => { const e = document.createElementNS(NS, name); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); if (parent) parent.append(e); return e; };
  const clock = (t) => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

  function setRunning(on) {
    q('#monitor-start').disabled = on || !selected?.id; q('#monitor-stop').disabled = !on;
    q('#monitor-interval').disabled = on; q('#monitor-export').disabled = !samples.length;
  }
  function setStatus(text) { q('#monitor-status').textContent = text; }

  async function start() {
    if (!selected?.id || !snapshotId) return;
    stop(); samples = []; meta = null; startAt = Date.now(); hoverT = null;
    const target = selected; q('#monitor-title').textContent = display(target.model || target.path || '');
    controller = new AbortController(); setRunning(true); setStatus('Starting the sampler…'); draw();
    try {
      const r = await fetch(`/api/monitor?device=${encodeURIComponent(target.id)}&snapshot=${encodeURIComponent(snapshotId)}&interval=${encodeURIComponent(q('#monitor-interval').value)}`, { headers: { 'X-Flash-Eraser-Request': 'monitor' }, signal: controller.signal });
      if (!r.ok) { const e = await r.json().catch(() => ({})); throw Error(e.error || `HTTP ${r.status}`); }
      const reader = r.body.getReader(), dec = new TextDecoder(); let buf = '';
      for (;;) {
        const { value, done } = await reader.read(); if (done) break;
        buf += dec.decode(value, { stream: true }); let i;
        while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); if (line.trim()) handle(JSON.parse(line)); }
      }
      setStatus(`Stopped. ${samples.length} samples.`);
    } catch (e) { if (e.name !== 'AbortError') setStatus(`Monitor unavailable: ${display(e.message)}`); else setStatus(`Stopped. ${samples.length} samples.`); }
    finally { controller = null; setRunning(false); }
  }
  function stop() { if (controller) controller.abort(); }
  function handle(e) {
    if (e.kind === 'start') { meta = e; setStatus(`Live · temperature from ${e.tempSource ?? 'unavailable'} · speed from ${e.speedSource ?? 'unavailable'}`); }
    else if (e.kind === 'sample') { samples.push(e); if (samples.length > 50000) samples.shift(); draw(); q('#monitor-export').disabled = false; }
    else if (e.kind === 'error') setStatus(`Monitor error: ${display(e.error)}`);
    else if (e.kind === 'end') setStatus(`Monitor ended: ${display(e.reason)}`);
  }

  function stats() {
    const s = samples, f = s[0], l = s[s.length - 1];
    const temps = s.map((x) => x.temperatureC).filter((v) => v != null), writes = s.map((x) => mbs(x.writeBps)).filter((v) => v != null);
    let written = 0; for (let i = 1; i < s.length; i++) if (s[i].writeBps != null) written += s[i].writeBps * (s[i].t - s[i - 1].t) / 1000;
    const thr = (k) => (f && l && l[k] != null && f[k] != null ? l[k] - f[k] : null);
    return { tempNow: l?.temperatureC ?? null, tempPeak: temps.length ? Math.max(...temps) : null, writeNow: mbs(l?.writeBps), writeAvg: writes.length ? writes.reduce((a, b) => a + b, 0) / writes.length : null,
      writePeak: writes.length ? Math.max(...writes) : null, readNow: mbs(l?.readBps), written, throttleSec: (thr('throttle1Seconds') ?? 0) + (thr('throttle2Seconds') ?? 0), throttleKnown: thr('throttle1Seconds') != null,
      throttleTransitions: (thr('throttle1Transitions') ?? 0) + (thr('throttle2Transitions') ?? 0), warnMin: thr('warningTempMinutes') };
  }
  function tile(label, value, sub = '', status = null) {
    const d = document.createElement('div'); d.className = 'mtile';
    const a = document.createElement('span'); a.textContent = label;
    const b = document.createElement('strong'); b.textContent = value;
    d.append(a, b);
    if (sub) { const c = document.createElement('small'); c.textContent = sub; d.append(c); }
    if (status) { const st = document.createElement('em'); st.className = `mstatus ${status.level}`; st.textContent = `${status.icon} ${status.label}`; d.append(st); }
    return d;
  }
  function renderTiles() {
    const s = stats(), box = q('#monitor-tiles'); box.replaceChildren();
    const w = meta?.warningC, c = meta?.criticalC;
    const tStatus = s.tempNow == null ? null : c != null && s.tempNow >= c ? { level: 'critical', icon: '⛔', label: 'At or above critical' } : w != null && s.tempNow >= w ? { level: 'warning', icon: '⚠', label: 'Above warning' } : null;
    box.append(
      tile('Temperature', `${fmt(s.tempNow, 0)} °C`, `peak ${fmt(s.tempPeak, 0)} °C${w != null ? ` · warning ${fmt(w, 0)} · critical ${fmt(c, 0)}` : ''}`, tStatus),
      tile('Write speed', `${fmt(s.writeNow, 0)} MB/s`, `avg ${fmt(s.writeAvg, 0)} · peak ${fmt(s.writePeak, 0)}`),
      tile('Read speed', `${fmt(s.readNow, 0)} MB/s`),
      tile('Throttling', s.throttleKnown ? `${fmt(s.throttleSec, 0)} s` : '—', s.throttleKnown ? `${s.throttleTransitions} transition(s) while monitoring` : 'not reported', s.throttleSec > 0 ? { level: 'serious', icon: '▲', label: 'Throttled' } : null),
      tile('Written while monitoring', `${fmt(s.written / 1e9, 1)} GB`, startAt ? `since ${clock(startAt)}` : ''),
    );
  }

  // One chart: series [{ key, color, label, get }] sharing the time axis [t0, t1].
  function chart(svg, { series, t0, t1, unit, yMin = 0, yMax, refs = [], bands = [] }) {
    svg.replaceChildren();
    const W = Math.max(320, svg.clientWidth || svg.parentNode.clientWidth || 640), H = Number(svg.getAttribute('height')) || 180;
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    const L = 48, R = 88, T = 10, B = 24, pw = W - L - R, ph = H - T - B;
    const x = (t) => L + ((t - t0) / Math.max(1, t1 - t0)) * pw, y = (v) => T + ph - ((v - yMin) / Math.max(1e-9, yMax - yMin)) * ph;
    el('rect', { x: L, y: T, width: pw, height: ph, fill: '#1a1a19', rx: 3 }, svg);
    for (const b of bands) el('rect', { x: x(b.from), y: T, width: Math.max(2, x(b.to) - x(b.from)), height: ph, fill: C.throttle, 'fill-opacity': 0.16 }, svg);
    for (let i = 0; i <= 4; i++) {
      const v = yMin + ((yMax - yMin) * i) / 4, yy = y(v);
      el('line', { x1: L, x2: L + pw, y1: yy, y2: yy, stroke: C.grid, 'stroke-width': 1 }, svg);
      el('text', { x: L - 6, y: yy + 3, fill: C.axis, 'font-size': 10, 'text-anchor': 'end' }, svg).textContent = `${fmt(v, 0)}`;
    }
    for (let i = 0; i <= 4; i++) { const t = t0 + ((t1 - t0) * i) / 4; el('text', { x: x(t), y: H - 6, fill: C.axis, 'font-size': 10, 'text-anchor': i === 0 ? 'start' : i === 4 ? 'end' : 'middle' }, svg).textContent = clock(t); }
    const labels = [];
    for (const r of refs) if (r.value != null && r.value >= yMin && r.value <= yMax) {
      el('line', { x1: L, x2: L + pw, y1: y(r.value), y2: y(r.value), stroke: r.color, 'stroke-width': 1.5, 'stroke-dasharray': '5 4' }, svg);
      labels.push({ y: y(r.value), text: `${r.icon} ${r.label}` });
    }
    const vis = samples.filter((s) => s.t >= t0);
    for (const s of series) {
      const pts = vis.filter((p) => s.get(p) != null).map((p) => `${x(p.t).toFixed(1)},${y(Math.min(yMax, Math.max(yMin, s.get(p)))).toFixed(1)}`);
      if (pts.length > 1) el('polyline', { points: pts.join(' '), fill: 'none', stroke: s.color, 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }, svg);
      const last = [...vis].reverse().find((p) => s.get(p) != null);
      if (last) {
        el('circle', { cx: x(last.t), cy: y(Math.min(yMax, Math.max(yMin, s.get(last)))), r: 4, fill: s.color, stroke: '#1a1a19', 'stroke-width': 2 }, svg);
        if (s.label) labels.push({ y: y(Math.min(yMax, Math.max(yMin, s.get(last)))), text: `${s.label} ${fmt(s.get(last), 0)}` });
      }
    }
    // Right-edge labels: keep at least 12 px apart so close limits or lines never overlap.
    labels.sort((p, q2) => p.y - q2.y);
    for (let i = 1; i < labels.length; i++) if (labels[i].y - labels[i - 1].y < 12) labels[i].y = labels[i - 1].y + 12;
    for (const lb of labels) el('text', { x: L + pw + 6, y: Math.min(H - 4, lb.y + 3), fill: C.text, 'font-size': 10 }, svg).textContent = lb.text;
    if (hoverT != null && hoverT >= t0) {
      const p = vis.reduce((a, b) => (Math.abs(b.t - hoverT) < Math.abs(a.t - hoverT) ? b : a), vis[0]);
      if (p) {
        el('line', { x1: x(p.t), x2: x(p.t), y1: T, y2: T + ph, stroke: C.text, 'stroke-opacity': 0.5, 'stroke-width': 1 }, svg);
        for (const s of series) if (s.get(p) != null) el('circle', { cx: x(p.t), cy: y(Math.min(yMax, Math.max(yMin, s.get(p)))), r: 4, fill: s.color, stroke: '#1a1a19', 'stroke-width': 2 }, svg);
      }
    }
    // Hit area: the whole plot, larger than any mark.
    const hit = el('rect', { x: L, y: T, width: pw, height: ph, fill: 'transparent' }, svg);
    hit.addEventListener('mousemove', (ev) => { const r = svg.getBoundingClientRect(); const px = ((ev.clientX - r.left) / r.width) * W; hoverT = t0 + ((px - L) / pw) * (t1 - t0); draw(); tooltip(ev); });
    hit.addEventListener('mouseleave', () => { hoverT = null; q('#monitor-tooltip').hidden = true; draw(); });
  }
  function tooltip(ev) {
    const tip = q('#monitor-tooltip'), vis = samples; if (!vis.length || hoverT == null) return;
    const p = vis.reduce((a, b) => (Math.abs(b.t - hoverT) < Math.abs(a.t - hoverT) ? b : a), vis[0]);
    tip.replaceChildren();
    const rows = [[clock(p.t), ''], ['Temperature', `${fmt(p.temperatureC, 1)} °C`], ['Write', `${fmt(mbs(p.writeBps), 0)} MB/s`], ['Read', `${fmt(mbs(p.readBps), 0)} MB/s`]];
    for (const [k, v] of rows) { const r = document.createElement('div'); const a = document.createElement('span'); a.textContent = k; const b = document.createElement('b'); b.textContent = v; r.append(a, b); tip.append(r); }
    const box = q('#monitor-charts').getBoundingClientRect();
    tip.hidden = false; tip.style.left = `${Math.min(box.width - 170, ev.clientX - box.left + 14)}px`; tip.style.top = `${ev.clientY - box.top + 10}px`;
  }

  function draw() {
    renderTiles();
    const now = samples.length ? samples[samples.length - 1].t : Date.now();
    const t1 = now, t0 = windowMin ? Math.max(samples[0]?.t ?? now, now - windowMin * 60000) : (samples[0]?.t ?? now - 60000);
    const vis = samples.filter((s) => s.t >= t0);
    const temps = vis.map((s) => s.temperatureC).filter((v) => v != null);
    const w = meta?.warningC, c = meta?.criticalC;
    const tMax = Math.max(40, ...temps, (c ?? w ?? 0)) + 5, tMin = Math.max(0, Math.min(20, ...(temps.length ? temps : [20])) - 5);
    const bands = [];
    for (let i = 1; i < samples.length; i++) {
      const a = samples[i - 1], b = samples[i];
      const d = (b.throttle1Seconds ?? 0) + (b.throttle2Seconds ?? 0) - ((a.throttle1Seconds ?? 0) + (a.throttle2Seconds ?? 0));
      if (d > 0 && b.t >= t0) { const last = bands[bands.length - 1]; if (last && last.to === a.t) last.to = b.t; else bands.push({ from: a.t, to: b.t }); }
    }
    const ty0 = Math.floor(tMin / 5) * 5, ty1 = ty0 + Math.ceil((tMax - ty0) / 20) * 20;
    chart(q('#monitor-temp'), { t0, t1: Math.max(t1, t0 + 60000), unit: '°C', yMin: ty0, yMax: ty1, bands,
      series: [{ key: 'temp', color: C.temp, label: '', get: (p) => p.temperatureC }],
      refs: [{ value: w, color: C.warn, icon: '⚠', label: `Warning ${fmt(w, 0)}` }, { value: c, color: C.crit, icon: '⛔', label: `Critical ${fmt(c, 0)}` }] });
    const speeds = vis.flatMap((s) => [mbs(s.writeBps), mbs(s.readBps)]).filter((v) => v != null);
    const sMax = Math.max(100, ...speeds);
    const step = sMax > 2000 ? 1000 : sMax > 500 ? 250 : 50;
    chart(q('#monitor-speed'), { t0, t1: Math.max(t1, t0 + 60000), unit: 'MB/s', yMin: 0, yMax: Math.ceil((sMax * 1.08) / (step * 4)) * step * 4,
      series: [{ key: 'write', color: C.write, label: 'Write', get: (p) => mbs(p.writeBps) }, { key: 'read', color: C.read, label: 'Read', get: (p) => mbs(p.readBps) }] });
    q('#monitor-throttle-key').hidden = !bands.length;
    // Screen readers get the latest values in the chart labels (not a live region: no announcement per sample).
    const st = stats(), none = !samples.length;
    q('#monitor-temp').setAttribute('aria-label', `Drive temperature over time, with the drive's warning and critical limits: ${none ? 'no samples yet' : `latest ${fmt(st.tempNow, 0)} °C, peak ${fmt(st.tempPeak, 0)} °C`}${w != null ? `, warning ${fmt(w, 0)} °C` : ''}${c != null ? `, critical ${fmt(c, 0)} °C` : ''}${bands.length ? ', throttling reported' : ''}.`);
    q('#monitor-speed').setAttribute('aria-label', `Write and read speed over time in megabytes per second: ${none ? 'no samples yet' : `latest write ${fmt(st.writeNow, 0)} MB/s, read ${fmt(st.readNow, 0)} MB/s, peak write ${fmt(st.writePeak, 0)} MB/s`}.`);
    renderTable();
  }
  function renderTable() {
    const body = q('#monitor-table tbody'); if (!body) return; body.replaceChildren();
    for (const s of samples.slice(-30).reverse()) {
      const tr = document.createElement('tr');
      for (const v of [clock(s.t), fmt(s.temperatureC, 1), fmt(mbs(s.writeBps), 0), fmt(mbs(s.readBps), 0), s.throttle1Seconds == null ? '—' : String((s.throttle1Seconds ?? 0) + (s.throttle2Seconds ?? 0))]) { const td = document.createElement('td'); td.textContent = v; tr.append(td); }
      body.append(tr);
    }
  }
  function exportCsv() {
    const head = 'time_iso,temperature_c,write_mb_s,read_mb_s,warning_temp_minutes,critical_temp_minutes,throttle1_transitions,throttle2_transitions,throttle1_seconds,throttle2_seconds';
    const rows = samples.map((s) => [new Date(s.t).toISOString(), s.temperatureC, mbs(s.writeBps)?.toFixed(1), mbs(s.readBps)?.toFixed(1), s.warningTempMinutes, s.criticalTempMinutes, s.throttle1Transitions, s.throttle2Transitions, s.throttle1Seconds, s.throttle2Seconds].map((v) => (v == null ? '' : v)).join(','));
    const url = URL.createObjectURL(new Blob([[head, ...rows].join('\n')], { type: 'text/csv' }));
    const a = document.createElement('a'); a.href = url; a.download = 'flash-eraser-monitor.csv'; a.click(); setTimeout(() => URL.revokeObjectURL(url), 0);
  }

  q('#monitor-start').addEventListener('click', start);
  q('#monitor-stop').addEventListener('click', stop);
  q('#monitor-export').addEventListener('click', exportCsv);
  q('#monitor-window').addEventListener('change', () => { windowMin = Number(q('#monitor-window').value); draw(); });
  window.addEventListener('resize', () => { if (samples.length) draw(); });
  // Enable Start when a drive is selected (app.js has no event for that; poll the selection cheaply).
  const syncStart = () => { if (!controller) q('#monitor-start').disabled = !selected?.id; };
  q('#devices').addEventListener('click', () => setTimeout(syncStart, 0));
  setInterval(syncStart, 500);
  window.flashEraserMonitor = { handle, draw, stats, samples: () => samples, meta: () => meta, start, running: () => Boolean(controller) };
  draw();
})();
