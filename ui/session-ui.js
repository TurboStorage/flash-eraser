// The page's side of the session key (session.js). In the Windows app the launcher adds the key to the requests
// and this file only asks whether they carry it. In a browser the page trades the one-time ticket from its
// address for the key, keeps it in memory, and sends it with every request that starts or stops something.
// window.flashEraserSession.headers() resolves to the headers to add; the panels wait for it.
(() => {
  const H = { 'X-Flash-Eraser-Request': 'session' }, STORE = 'flash-eraser-next-load', TICKET_RE = /^[0-9a-f]{64}$/;
  let key = null;
  const headers = () => (key ? { 'X-Flash-Eraser-Session': key } : {});
  const post = async (path, ticket, more = {}) => { const r = await fetch(path, { method: 'POST', headers: { ...H, ...headers(), 'Content-Type': 'application/json' }, body: JSON.stringify({ ticket, ...more }) }); return r.ok ? r.json() : null; };

  // Root runs this server with no terminal to ask in: the page shows a command that names the hash of this server
  // run and a secret the page keeps, and asks until root has run it. The reload then loads every panel with the key.
  async function askRoot(run) {
    const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
    const secret = hex(window.crypto.getRandomValues(new Uint8Array(32)));
    const code = hex(new Uint8Array(await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(run + secret)))).slice(0, 32);
    document.querySelector('#session-how').textContent = 'To let it erase and change drives, run this command in a terminal (as root, leave out sudo). The page then goes on by itself. Run it only if the address of this page is the one Flash Eraser printed when it started.';
    const command = document.querySelector('#session-command'); command.textContent = `sudo touch /run/flash-eraser/yes-${code}`; command.hidden = false;
    while (!key) {
      await new Promise((r) => setTimeout(r, 1000));
      const r = await fetch('/api/session', { method: 'POST', headers: { ...H, 'Content-Type': 'application/json' }, body: JSON.stringify({ secret }) }).then((x) => x.json()).catch(() => null);
      key = r?.key ?? null;
      // Another run of the server, or another program on its port: this secret is not used again.
      if (!key && r && r.run !== run) { command.hidden = true; document.querySelector('#session-how').textContent = 'Flash Eraser was started again. Reload this page to let it in.'; return; }
    }
    // With no storage a reload would lose the key, so the page carries on as it is.
    try { window.sessionStorage.setItem(STORE, ''); window.sessionStorage.removeItem(STORE); } catch { document.querySelector('#session-lost').hidden = true; return; }
    window.location.reload();
  }

  async function start() {
    const fromFile = /^#ticket=([0-9a-f]{64})$/.exec(window.location.hash)?.[1];
    if (fromFile) window.history.replaceState(null, '', window.location.pathname);
    let left = null; try { left = window.sessionStorage.getItem(STORE); window.sessionStorage.removeItem(STORE); } catch { /* no storage: a reload needs a new page */ }
    const ticket = fromFile ?? (TICKET_RE.test(left ?? '') ? left : null);
    // On Windows and under sudo the server holds the answer until its console says yes to the number shown here.
    const check = String(window.crypto.getRandomValues(new Uint32Array(1))[0] % 10000).padStart(4, '0');
    document.querySelector('#session-check').textContent = check;
    const slow = ticket && setTimeout(() => { document.querySelector('#session-wait').hidden = false; }, 700);
    // After a reload the page before this one may still be handing its ticket in, so ask again for a moment.
    for (let i = 0; ticket && !key && i < (fromFile ? 1 : 10); i++) {
      if (i) await new Promise((r) => setTimeout(r, 200));
      key = (await post('/api/session', ticket, { check }).catch(() => null))?.key ?? null;
    }
    clearTimeout(slow); document.querySelector('#session-wait').hidden = true;
    const s = await fetch('/api/session', { headers: { ...H, ...headers() } }).then((r) => r.json()).catch(() => null);
    document.querySelector('#session-lost').hidden = !(s?.needed === true && s.ok !== true);
    if (s?.problem && s.ok !== true) document.querySelector('#session-how').textContent = s.problem;
    if (s?.run && s.ok !== true) askRoot(s.run);
  }
  // Leaving: a ticket for the next load of this tab. It works once and for a few seconds.
  window.addEventListener('pagehide', () => {
    if (!key) return;
    const ticket = [...window.crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, '0')).join('');
    try { window.sessionStorage.setItem(STORE, ticket); } catch { return; }
    fetch('/api/session/resume', { method: 'POST', keepalive: true, headers: { ...H, ...headers(), 'Content-Type': 'application/json' }, body: JSON.stringify({ ticket }) }).catch(() => {});
  });
  const ready = start();
  window.flashEraserSession = { headers: () => ready.then(headers) };
})();
