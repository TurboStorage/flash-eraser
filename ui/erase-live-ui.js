// Live erase view: what the running job reports, drawn as it happens. erase-ui.js calls render(status) with each
// /api/erase/job answer. Every mark is something the job, the drive or the read-back reported: percentages are the
// drive's own readings, map cells are bytes written or read back, ticks are blocks that were read at that position.
// Time left is worked out from those readings and says "about". A route without a percentage says so.
// Chart surface #1a1a19; one blue hue in steps for amount, status colors only for read-back results.
(() => {
  const NS = 'http://www.w3.org/2000/svg';
  const C = { grid: '#ffffff1a', axis: '#c3c2b7', muted: '#a8a69c', line: '#3987e5', surface: '#1a1a19', ok: '#0ca30c', bad: '#ff7b7b', other: '#a8a69c' };
  const TITLES = {
    check: ['Check', 'Reading the drive and its driver'], lock: ['Lock', 'Locking the volumes and taking the disk offline'], mark: ['Test blocks', 'Writing test blocks to look for afterwards'],
    password: ['Password', 'Saving and showing the temporary password, then setting it'], erase: ['Erase', 'The drive is working on the command'], write: ['Write', 'Overwriting every block'], verify: ['Read back', 'Reading blocks back from the drive'],
    restore: ['Put back', 'Writing the saved blocks back'], finish: ['Finish', 'Unlocking and bringing the disk online'],
  };
  const READY = 'Getting ready: reading the drive again before anything is changed';
  const COLS = 40, ROWS = 8, CELLS = COLS * ROWS;
  let v = null;

  const make = (tag, cls = '', text = null) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const svg = (name, attrs = {}, parent = null) => { const e = document.createElementNS(NS, name); for (const [k, x] of Object.entries(attrs)) e.setAttribute(k, x); if (parent) parent.append(e); return e; };
  const span = (ms) => { if (!Number.isFinite(ms)) return '—'; const s = Math.max(0, ms) / 1000; if (s < 9.95) return `${s.toFixed(1)} s`; const r = Math.round(s); return r < 60 ? `${r} s` : r < 3600 ? `${Math.floor(r / 60)} min ${r % 60} s` : `${Math.floor(r / 3600)} h ${Math.floor((r % 3600) / 60)} min`; };
  const about = (ms) => { const s = Math.max(1, ms / 1000); return s < 60 ? `about ${Math.ceil(s / 5) * 5} s left` : s < 5400 ? `about ${Math.round(s / 60)} min left` : `about ${(s / 3600).toFixed(1)} h left`; };
  const gb = (b) => (!Number.isFinite(b) ? '—' : b >= 1e12 ? `${(b / 1e12).toFixed(2)} TB` : b >= 1e9 ? `${(b / 1e9).toFixed(1)} GB` : `${(b / 1e6).toFixed(1)} MB`);
  const pct = (n) => (n >= 100 ? '100%' : `${n.toFixed(n < 10 ? 1 : 0)}%`);
  const at = (s) => Date.parse(s), clock = (ms) => new Date(ms).toLocaleTimeString();

  // The stages this job goes through: the ones it reported, and the ones still ahead on its route.
  function stagesOf(st) {
    const seen = st.live.stages, over = st.method === 'overwrite', ended = st.state !== 'running';
    const has = (id) => seen.some((x) => x.id === id);
    // A job may send its own route (Linux has no lock or finish step); else the Windows route.
    const plan = st.live.route ? [...st.live.route] : (over ? ['check', 'lock', 'write', 'verify', 'finish'] : ['check', 'lock', 'mark', 'erase', 'verify', 'finish']);
    // A route without a finish step (Linux) puts the restore last.
    if (has('restore')) { if (has('verify')) plan.splice(plan.includes('finish') ? plan.indexOf('finish') : plan.length, 0, 'restore'); else plan[plan.indexOf('verify')] = 'restore'; }
    // A job that did not pass: the step it stopped at is the last one before the clean-up steps.
    const stopped = ended && !['passed', 'done'].includes(st.state) ? seen.filter((x) => !['restore', 'finish'].includes(x.id)).at(-1)?.id : null;
    const end = ended && st.finishedAt ? at(st.finishedAt) : at(st.now);
    return plan.map((id) => {
      const i = seen.findIndex((x) => x.id === id);
      if (i < 0) return { id, state: ended || has('finish') ? 'skipped' : 'pending', ms: null };
      // The time limit passed while the drive still worked: the job let go of the disk, the erase did not finish.
      if (st.result?.stillRunning && id === 'finish') return { id, state: 'released', from: at(seen[i].at), ms: end - at(seen[i].at) };
      const next = seen[i + 1], current = !next && !ended;
      return { id, state: current ? 'current' : id === stopped ? (st.result?.stillRunning ? 'working' : st.result?.stopped ? 'halted' : ['unknown', 'partly-checked', 'not-checked'].includes(st.state) ? 'unsure' : 'bad') : 'done', from: at(seen[i].at), ms: (next ? at(next.at) : end) - at(seen[i].at) };
    });
  }

  // Bytes written and read back, from the job's progress file; the last figure stays when the file is gone.
  function amounts(st) {
    const p = st.progress, live = st.live, size = live.size;
    if (p?.phase === 'write' && p.size) Object.assign(v.amount, { size: p.size, written: p.written ?? 0, pass: p.pass ?? 1, passes: p.passes ?? 1 });
    if (p?.phase === 'verify' && p.of) Object.assign(v.amount, { size: p.of, read: p.verified ?? 0 });
    const a = v.amount, ids = live.stages.map((s) => s.id);
    a.size ??= size; a.passes = live.pass?.passes ?? a.passes ?? 1;
    if (live.pass?.pass > (a.pass ?? 1)) { a.pass = live.pass.pass; a.written = 0; }
    if (ids.includes('verify')) { a.written = a.size; a.pass = a.passes; }
    if (st.state === 'passed' && st.live.fullReadBack) a.read = a.size;
    if (st.result?.stopped === 'write' && Number.isFinite(st.result.written)) a.written = st.result.written; // the exact end, past the last progress report
    // The pace over the last half minute, so a drive that slows down shows it; bytes written or read back since the job's stage began.
    const stage = ids.at(-1), done = stage === 'verify' ? a.read : (a.pass - 1) * a.size + a.written, log = v.pace, t = at(st.now);
    if (log.stage !== stage) { log.stage = stage; log.list = []; }
    if (log.list.at(-1)?.done !== done) log.list.push({ t, done });
    while (log.list.length > 2 && t - log.list[1].t > 30000) log.list.shift();
    const f = log.list[0], l = log.list.at(-1); a.bps = l && l.t - f.t >= 3000 && l.done > f.done ? ((l.done - f.done) * 1000) / (l.t - f.t) : null;
    return a;
  }

  // Time left from the readings themselves: the pace between the first and the last one.
  function sanitizeLeft(readings, nowMs) {
    const r = readings.filter((x) => !x.done); if (r.length < 2) return null;
    const a = r[0], b = r.at(-1), rate = (b.percent - a.percent) / (at(b.at) - at(a.at));
    if (!(rate > 0)) return null;
    const left = (100 - b.percent) / rate - (nowMs - at(b.at)); return left > 0 ? left : null;
  }

  function build(id) {
    const root = document.querySelector('#erase-live'); root.replaceChildren(); root.hidden = false;
    const p = { id, root, amount: { size: null, written: 0, read: 0, pass: 1, passes: 1 }, pace: { stage: null, list: [] }, last: null };
    const head = make('div', 'elive-head'), main = make('div', 'elive-main'); p.hero = make('strong', 'elive-hero'); const names = make('div', 'elive-names');
    p.title = make('b'); p.sub = make('span'); p.drive = make('span'); names.append(p.title, p.sub, p.drive); main.append(p.hero, names);
    p.stats = make('dl', 'elive-stats'); p.stat = {};
    for (const [k, label] of [['elapsed', 'Elapsed'], ['temp', 'Temperature'], ['age', 'Last report']]) { const d = make('div'), dd = make('dd', '', '—'), dt = make('dt', '', label); const note = make('dd', 'elive-when'); d.append(dt, dd, note); p.stat[k] = dd; p.stat[`${k}Note`] = note; p.stat[`${k}Label`] = dt; p.stats.append(d); }
    head.append(main, p.stats);
    p.stall = make('p', 'elive-stall'); p.stall.setAttribute('role', 'status');
    p.track = make('ol', 'elive-track');
    p.fig = make('figure', 'elive-fig'); p.figHead = make('figcaption'); p.figBox = make('div', 'elive-plot'); p.figNote = make('p', 'elive-note'); p.fig.append(p.figHead, p.figBox, p.figNote);
    p.strip = make('figure', 'elive-fig'); p.stripHead = make('figcaption'); p.stripBox = make('div', 'elive-plot'); p.stripNote = make('p', 'elive-note'); p.strip.append(p.stripHead, p.stripBox, p.stripNote);
    p.more = make('details', 'elive-more'); p.table = make('table', 'mtable'); p.more.append(make('summary', '', 'Times and readings as a table'), p.table);
    p.tip = make('div', 'mtooltip'); p.tip.hidden = true;
    for (const [box, key] of [[p.figBox, 'nearFig'], [p.stripBox, 'nearStrip']]) {
      box.addEventListener('pointermove', (ev) => {
        const r = box.getBoundingClientRect(), o = root.getBoundingClientRect(), hit = p[key]?.(ev.clientX - r.left, ev.clientY - r.top);
        p.tip.hidden = !hit; if (!hit) return;
        p.tip.textContent = hit; const x = ev.clientX - o.left; p.tip.style.left = `${Math.min(Math.max(8, x + 12), Math.max(8, o.width - 220))}px`; p.tip.style.top = `${ev.clientY - o.top + 14}px`;
      });
      box.addEventListener('pointerleave', () => { p.tip.hidden = true; });
    }
    root.append(head, p.stall, p.track, p.fig, p.strip, p.more, p.tip);
    return p;
  }

  const name = (s) => (s.state === 'released' ? 'Disk' : TITLES[s.id][0]);
  function drawTrack(stages) {
    v.track.replaceChildren(); v.track.style.gridTemplateColumns = `repeat(${stages.length}, minmax(0, 1fr))`;
    const MARK = { done: '✔', current: '●', pending: '○', skipped: '–', bad: '✖', unsure: '?', halted: '■', working: '●', released: '–' };
    for (const s of stages) {
      const li = make('li', s.state); if (s.state === 'current') li.setAttribute('aria-current', 'step');
      li.append(make('i'), make('b', '', `${MARK[s.state]} ${name(s)}`), make('span', '', s.state === 'released' ? 'left offline' : s.state === 'pending' ? 'to do' : s.state === 'skipped' ? 'not run' : span(s.ms)));
      v.track.append(li);
    }
  }

  function legend(box, title, items) {
    box.replaceChildren(make('b', '', title)); const l = make('span', 'elive-legend');
    for (const [cls, text] of items) { const s = make('span'); s.append(make('i', cls), text); l.append(s); }
    if (items.length) box.append(l);
  }

  // Percent over time since the command went out: one dot per reading.
  function drawPercent(st, stages, nowMs) {
    const erase = stages.find((s) => s.id === 'erase'), readings = st.live.readings, box = v.figBox;
    legend(v.figHead, 'Erase progress reported by the drive', []);
    box.replaceChildren(); v.nearFig = null;
    if (!erase?.from || (st.state !== 'running' && st.result?.commandState === 'not-sent')) { box.append(make('p', 'elive-wait', st.state === 'running' ? 'Starts when the erase command goes out.' : st.action === 'settle' ? 'This check sends no erase command.' : 'The erase command was not sent.')); v.figNote.textContent = ''; return; }
    if (!/^(ata-|scsi-)?sanitize/.test(st.method)) { box.append(make('p', 'elive-wait', erase.state === 'current' ? `This route reports no percentage. The drive has been working for ${span(erase.ms)}.` : `This route reports no percentage. The command took ${span(erase.ms)}.`)); v.figNote.textContent = ''; return; }
    const W = Math.max(320, box.clientWidth || 600), H = 180, L = 40, R = 40, T = 12, B = 24, w = W - L - R, h = H - T - B;
    const total = Math.max(erase.state === 'current' ? nowMs - erase.from : erase.ms, ...readings.map((r) => at(r.at) - erase.from), 5000);
    const X = (ms) => L + (w * ms) / total, Y = (p) => T + h - (h * p) / 100;
    const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': `Percent done over time, ${readings.length} readings${readings.length ? `, last ${pct(readings.at(-1).percent)}` : ''}` }, box);
    for (const p of [0, 25, 50, 75, 100]) { svg('line', { x1: L, x2: W - R, y1: Y(p), y2: Y(p), stroke: C.grid }, s); const t = svg('text', { x: L - 8, y: Y(p) + 4, fill: C.muted, 'font-size': 11, 'text-anchor': 'end' }, s); t.textContent = `${p}%`; }
    const step = [1, 2, 5, 10, 20, 30, 60, 120, 300, 600, 1200, 1800, 3600, 7200, 14400].find((x) => total / 1000 / x <= 8) ?? 28800;
    for (let x = 0; x * 1000 <= total; x += step) { const t = svg('text', { x: X(x * 1000), y: H - 6, fill: C.muted, 'font-size': 11, 'text-anchor': 'middle' }, s); t.textContent = x < 60 ? `${x} s` : x < 3600 ? `${+(x / 60).toFixed(1)} min` : `${+(x / 3600).toFixed(1)} h`; }
    const pts = readings.map((r) => ({ x: X(at(r.at) - erase.from), y: Y(r.percent), r }));
    if (pts.length > 1) svg('polyline', { points: pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' '), fill: 'none', stroke: C.line, 'stroke-width': 2, 'stroke-linejoin': 'round' }, s);
    if (pts.length <= 80) for (const p of pts) svg('circle', { cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: 4, fill: C.line, stroke: C.surface, 'stroke-width': 2 }, s);
    const words = (r) => `${r.done ? 'The drive reported it finished' : `${r.percent.toFixed(1)}% done`} · ${span(at(r.at) - erase.from)} after the command`;
    v.nearFig = (x) => { if (!pts.length) return null; const n = pts.reduce((a, b) => (Math.abs(b.x - x) < Math.abs(a.x - x) ? b : a)); return Math.abs(n.x - x) < 40 ? words(n.r) : null; };
    const e = st.live.readEveryMs, slow = e && erase.state === 'current' && erase.ms > e.slowAfter;
    v.figNote.textContent = ['unsure', 'working'].includes(erase.state) ? `${readings.length} reading${readings.length === 1 ? '' : 's'}; no end reported by the drive in ${span(erase.ms)}.`
      : erase.state !== 'current' ? `${readings.length} reading${readings.length === 1 ? '' : 's'}; the command took ${span(erase.ms)}.`
      : !readings.length ? 'The command is out. Waiting for the first percentage from the drive.'
        : slow ? `Read every ${e.slow / 60000} minutes now, because asking often can slow the drive down.` : 'Read from the drive every few seconds.';
  }

  // The drive as cells in address order. A cell fills as its share of the bytes is written, then read back.
  function drawMap(st) {
    const a = amounts(st), box = v.figBox, each = a.size / CELLS;
    legend(v.figHead, a.passes > 1 ? `Drive map, pass ${a.pass} of ${a.passes}` : 'Drive map', [['s0', 'to do'], ['s1', 'written'], ['s2', 'read back']]);
    box.replaceChildren(); v.nearFig = null;
    if (!a.size) { box.append(make('p', 'elive-wait', 'Waiting for the first figure from the write.')); return; }
    const W = Math.max(320, box.clientWidth || 600), gap = 2, cw = (W - gap * (COLS - 1)) / COLS, ch = 16, H = ROWS * ch + (ROWS - 1) * gap;
    const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': `${gb(a.written)} of ${gb(a.size)} written, ${gb(a.read)} read back` }, box);
    for (let i = 0; i < CELLS; i++) {
      const x = (i % COLS) * (cw + gap), y = Math.floor(i / COLS) * (ch + gap), part = (done) => Math.max(0, Math.min(1, (done - i * each) / each));
      svg('rect', { x: x.toFixed(2), y, width: cw.toFixed(2), height: ch, class: 'c0' }, s);
      const wr = part(a.written), rd = part(a.read);
      if (wr > 0 && rd < 1) svg('rect', { x: x.toFixed(2), y, width: (cw * wr).toFixed(2), height: ch, class: 'c1' }, s);
      if (rd > 0) svg('rect', { x: x.toFixed(2), y, width: (cw * rd).toFixed(2), height: ch, class: 'c2' }, s);
    }
    v.nearFig = (x, y) => { const c = Math.floor(x / (cw + gap)), r = Math.floor(y / (ch + gap)); if (c < 0 || c >= COLS || r < 0 || r >= ROWS) return null; const i = r * COLS + c, end = (i + 1) * each;
      return `${gb(i * each)} to ${gb(end)}: ${a.read >= end ? 'read back' : a.written >= end ? 'written' : a.written > i * each ? 'being written' : 'to do'}`; };
    v.figNote.textContent = `Each cell is ${gb(each)}, in address order. ${gb(a.written)} of ${gb(a.size)} written${a.read ? `, ${gb(a.read)} read back` : ''}.`;
  }

  // A read-back that reports counts and no positions, in words.
  function readSummary(x) {
    const n = x.samplesPlanned > (x.samples ?? 0) ? `${x.samples ?? 0} of ${x.samplesPlanned}` : x.samples ?? '?';
    const parts = [`test blocks still there: ${x.markersLeft ?? '?'}`, `partition signatures: ${x.signatures?.length ?? '?'}`, x.expect === 'any' ? `sampled blocks read: ${n}, holding a test block: ${x.samplesOff ?? '?'}` : `sampled blocks read: ${n}, not as expected: ${x.samplesOff ?? '?'}`];
    if (x.patternOff > 0 && !(x.samplesOff > 0)) parts.push(`other bytes, which a crypto erase allows: ${x.patternOff}`);
    if (x.dataSamples > 0) parts.push(`old data still readable: ${x.dataSurvived ?? '?'} of ${x.dataSamples} samples`);
    if (x.dataUnread > 0) parts.push(`blocks that could not be read before the erase, so not compared: ${x.dataUnread}`);
    if (x.notReturned > 0) parts.push(`reads that returned no data: ${x.notReturned}`);
    const text = parts.join('; ');
    return `${x.error ? `Read back stopped: ${x.error}. ` : ''}${text[0].toUpperCase()}${text.slice(1)}. This route reports no positions.`;
  }

  // Where the read-back looked, along the drive's addresses.
  function drawStrip(st) {
    const c = st.live.checks, size = st.live.size, box = v.stripBox, over = st.method === 'overwrite';
    v.strip.hidden = over; if (over) return;
    box.replaceChildren(); v.nearStrip = null;
    if (!c || !size) { legend(v.stripHead, 'Read-back positions', []); const began = st.live.stages.some((x) => x.id === 'verify'), ended = st.state !== 'running'; box.append(make('p', 'elive-wait', ended && st.result?.verify ? readSummary(st.result.verify) : began ? (ended ? 'The read-back ran, but gave no positions to show. The result is below.' : 'The drive is being read back.') : ended ? 'No read-back ran.' : 'Shown when the drive is read back after the erase.')); v.stripNote.textContent = ''; return; }
    // Only a sample with a known pattern can read as expected. Otherwise it is looked through for the test block, no more.
    const known = c.expect === 'zeros' || c.expect === 'ones', good = known ? `read as ${c.expect}` : c.expect === 'any' ? 'free of the test block' : 'read as expected';
    const lanes = [['Test blocks', c.m, 'gone', 'still there'], ['Samples', c.s, good, known ? 'read as something else' : 'hold the test block'], ['Old data', c.d, 'changed', 'still readable']].filter(([, l]) => l.length);
    const bad = (x) => !x[1] && !x[2], some = (f) => lanes.some(([, l]) => l.some(f));
    legend(v.stripHead, 'Read-back positions', [['ok', 'as it should be'], ...(some(bad) ? [['bad', 'not as it should be']] : []), ...(some((x) => x[2]) ? [['other', 'other bytes, allowed after a crypto erase']] : [])]);
    const W = Math.max(320, box.clientWidth || 600), L = 88, R = 88, lh = 24, H = lanes.length * lh + 20, w = W - L - R, X = (o) => L + (w * o) / size, hits = [];
    const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': lanes.map(([n, l, good]) => `${n}: ${l.filter((x) => x[1]).length} of ${l.length} ${good}`).join('. ') }, box);
    lanes.forEach(([name, list, good, not], i) => {
      const y = i * lh + lh / 2, okN = list.filter((x) => x[1]).length, failed = list.some(bad), mark = failed ? '✖ ' : okN === list.length ? '✔ ' : '';
      const t = svg('text', { x: 0, y: y + 4, fill: C.axis, 'font-size': 11 }, s); t.textContent = name;
      svg('line', { x1: L, x2: W - R, y1: y, y2: y, stroke: C.grid }, s);
      for (const [off, ok, other] of [...list].sort((a, b) => b[1] - a[1])) { const x = X(off), tall = ok || other ? 6 : 9; svg('line', { x1: x.toFixed(1), x2: x.toFixed(1), y1: y - tall, y2: y + tall, stroke: ok ? C.ok : other ? C.other : C.bad, 'stroke-width': 2 }, s); hits.push({ x, y, text: `${name}, ${gb(off)}: ${ok ? good : other ? 'other bytes, allowed after a crypto erase' : not}` }); }
      const n = svg('text', { x: W, y: y + 4, fill: failed ? C.bad : C.axis, 'font-size': 11, 'text-anchor': 'end' }, s); n.textContent = `${mark}${okN} of ${list.length}`;
    });
    for (const [x, anchor, text] of [[L, 'start', '0'], [W - R, 'end', gb(size)]]) { const t = svg('text', { x, y: H - 4, fill: C.muted, 'font-size': 11, 'text-anchor': anchor }, s); t.textContent = text; }
    v.nearStrip = (x, y) => { const n = hits.reduce((a, b) => (Math.hypot(b.x - x, b.y - y) < Math.hypot(a.x - x, a.y - y) ? b : a), { x: -1e6, y: -1e6 }); return Math.hypot(n.x - x, n.y - y) < 16 ? n.text : null; };
    v.stripNote.textContent = `Each tick is one block read from the drive after the erase.${c.expect === 'any' ? ' What this drive returns for blocks after the erase is not known here, so samples are only searched for the test block.' : ''}`;
  }

  function drawTable(st, stages) {
    const rows = [['Step', 'Started', 'Took']], clock = (ms) => new Date(ms).toLocaleTimeString();
    for (const s of stages) rows.push([name(s), s.from ? clock(s.from) : s.state === 'pending' ? 'to do' : 'not run', s.from ? span(s.ms) : '—']);
    if (st.live.readings.length) { rows.push(['Drive reading', 'Time', 'Percent']); for (const r of st.live.readings.slice(-200)) rows.push([r.done ? 'Finished' : 'In progress', clock(at(r.at)), `${r.percent.toFixed(1)}%`]); }
    v.table.replaceChildren();
    for (const r of rows) { const tr = make('tr'), h = r[0] === 'Step' || r[0] === 'Drive reading'; for (const c of r) tr.append(make(h ? 'th' : 'td', '', c)); v.table.append(tr); }
  }

  function clear() { v = null; const r = document.querySelector('#erase-live'); r.hidden = true; r.replaceChildren(); }
  // Returns true when the view shows this job; false when its route reports no stages (the plain bar is used then).
  function render(st) {
    if (!Array.isArray(st?.live?.stages)) { if (v) clear(); return false; }
    if (v?.id !== st.id) v = build(st.id);
    v.last = st; v.root.hidden = false;
    const nowMs = at(st.now), running = st.state === 'running', stages = stagesOf(st), over = st.method === 'overwrite', cur = stages.find((s) => s.state === 'current');
    const readings = st.live.readings, last = readings.at(-1), a = over ? amounts(st) : null; let hero, sub, age = null;
    const step = `Step ${cur ? stages.indexOf(cur) + 1 : 0} of ${stages.length}`;
    if (!running) { hero = ['passed', 'done'].includes(st.state) ? 'Done' : st.result?.stillRunning ? 'Still running' : st.result?.stopped ? 'Stopped' : { 'partly-checked': 'Partly checked', 'not-checked': 'Not checked' }[st.state] ?? 'Ended'; sub = 'Result below'; }
    else if (cur?.id === 'erase' && last) { hero = pct(last.percent); const left = st.live.stall ? null : sanitizeLeft(readings, nowMs); sub = left ? about(left) : 'percent from the drive'; age = nowMs - at(last.at); }
    else if (cur?.id === 'write' && a.size) {
      hero = pct((100 * ((a.pass - 1) * a.size + a.written)) / (a.passes * a.size));
      sub = a.bps ? `${Math.round(a.bps / 1e6)} MB/s now · ${about((((a.passes - a.pass + 1) * a.size - a.written) / a.bps) * 1000)} to write` : `pass ${a.pass} of ${a.passes}`;
    } else if (cur?.id === 'verify' && a?.read) { hero = pct((100 * a.read) / a.size); sub = a.bps ? `${Math.round(a.bps / 1e6)} MB/s now · ${about(((a.size - a.read) / a.bps) * 1000)} to read back` : `${gb(a.read)} of ${gb(a.size)} read back`; }
    else { hero = step.replace('Step ', '').replace(' of ', '/'); sub = step; }
    v.hero.textContent = hero; v.title.textContent = running ? (cur ? TITLES[cur.id][1] : READY) : st.label ?? ''; v.sub.textContent = sub; v.drive.textContent = st.drive ?? '';
    v.root.className = `elive ${running ? 'running' : st.state}`;
    v.stat.elapsed.textContent = span((st.finishedAt ? at(st.finishedAt) : nowMs) - at(st.startedAt));
    v.stat.temp.textContent = st.live.temperatureC == null ? '—' : `${Math.round(st.live.temperatureC)} °C`;
    // A drive busy with the erase may not answer: the last reading stays, with its time.
    const read = at(st.live.temperatureAt); v.stat.tempNote.textContent = st.live.temperatureC != null && Number.isFinite(read) && (!running || nowMs - read > 10000) ? `at ${clock(read)}` : '';
    if (over) { v.stat.ageLabel.textContent = 'Written'; v.stat.age.textContent = a.size ? gb((a.pass - 1) * a.size + a.written) : '—'; }
    else {
      // The drive's last percentage, or on a route without one the last step the erase reported.
      const said = Math.max(...[last?.at, st.live.stages.at(-1)?.at].filter(Boolean).map(at)); age ??= nowMs - said;
      v.stat.age.textContent = !Number.isFinite(said) ? '—' : !running ? clock(said) : age < 1500 ? 'now' : `${span(age)} ago`;
    }
    const stall = st.live.stall?.text ?? ''; v.stall.hidden = !stall; if (v.stall.textContent !== stall) v.stall.textContent = stall;
    drawTrack(stages);
    if (over) drawMap(st); else drawPercent(st, stages, nowMs);
    drawStrip(st); drawTable(st, stages);
    return true;
  }
  window.flashEraserLive = {
    render, clear, title: (st) => { const c = st?.live?.stages?.at(-1); return TITLES[c?.id]?.[1] ?? READY; },
  };
  window.addEventListener('resize', () => { if (v?.last && !v.root.hidden) render(v.last); });
})();
