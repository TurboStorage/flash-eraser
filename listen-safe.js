// Listens on an OS-assigned port without landing on a port that fetch and browsers refuse.
//
// Node's fetch (undici) and browsers refuse to connect to a "bad port". The list is the table in the WHATWG Fetch
// standard, section 2.9 "Port blocking" (https://fetch.spec.whatwg.org/#port-blocking), read 2026-12-15, copied in its
// order (83 rows, port 0 included). On this PC the TCP dynamic range is 1024-65534 (netsh int ipv4 show dynamicport tcp),
// so the OS can hand out one of them: fetch then fails with "TypeError: fetch failed, cause: bad port" (seen in
// selftest-elevated.test.js), and a browser cannot load a page served from one (ERR_UNSAFE_PORT). Used by the tests and
// by server.js when PORT is not set.

export const FETCH_BAD_PORTS = new Set([
  0, 1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102, 103, 104, 109,
  110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530, 531,
  532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060,
  5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080,
]);

// Retries after the first listen: 21 listens at most.
export const LISTEN_RETRIES = 20;

// Listens on an OS-assigned port (port 0). If the port is on the Fetch bad-port list, closes the server and listens
// again, up to LISTEN_RETRIES times. Returns the port. Takes any object with listen(port, host, cb), address(), close(cb)
// and, optionally, once/removeListener, so a fake server can drive it.
export async function listenSafe(server, host = '127.0.0.1') {
  let bad = null;
  for (let attempt = 0; attempt <= LISTEN_RETRIES; attempt++) {
    await new Promise((resolve, reject) => {
      const onError = (e) => reject(e);
      server.once?.('error', onError);
      server.listen(0, host, () => { server.removeListener?.('error', onError); resolve(); });
    });
    const { port } = server.address();
    if (!FETCH_BAD_PORTS.has(port)) return port;
    bad = port;
    await new Promise((resolve) => server.close(resolve));
  }
  throw new Error(`listenSafe: the OS gave fetch bad port ${bad} on all ${LISTEN_RETRIES + 1} attempts`);
}
