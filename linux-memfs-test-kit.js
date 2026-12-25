// A file system in memory with what the held job folders need: folder descriptors that stay with their folder when it
// is moved, /proc/self/fd, links, owners and modes. Paths are POSIX. It runs the same on every system.
// hook(n, call) is told before the n-th call, so a test can change the tree at any point.
const C = Object.freeze({ O_RDONLY: 0, O_WRONLY: 1, O_CREAT: 0o100, O_EXCL: 0o200, O_NONBLOCK: 0o4000, O_DIRECTORY: 0o200000, O_NOFOLLOW: 0o400000 });

const fail = (code, p) => Object.assign(new Error(`${code}: '${p}'`), { code, path: p });

export function memFs({ uid = 0, proc = true } = {}) {
  let inode = 1, nextFd = 3;
  const make = (type, mode, owner = uid) => ({ type, mode, uid: owner, ino: inode++, nlink: 1, entries: type === 'dir' ? new Map() : null, data: Buffer.alloc(0), target: null, mtimeMs: Date.now() });
  const root = make('dir', 0o755);
  const open = new Map();
  const fs = { constants: C, hook: null, calls: 0, proc, opened: [] };

  // { parent, name, node } for a path; node is undefined when the last name does not exist.
  const walk = (p, followLast, depth = 0) => {
    if (depth > 8) throw fail('ELOOP', p);
    const under = /^\/proc\/self\/fd\/(\d+)(\/.*)?$/.exec(p);
    let node = root, rest = p;
    if (under) {
      if (!fs.proc || !open.has(Number(under[1]))) throw fail('ENOENT', p);
      node = open.get(Number(under[1]));
      rest = under[2] ?? '';
    }
    const parts = rest.split('/').filter((x) => x && x !== '.');
    let parent = null, name = null;
    for (let i = 0; i < parts.length; i++) {
      if (node?.type !== 'dir') throw fail(node ? 'ENOTDIR' : 'ENOENT', p);
      parent = node;
      name = parts[i];
      node = parent.entries.get(name);
      if (node?.type === 'link' && (followLast || i < parts.length - 1)) node = walk(node.target, true, depth + 1).node;
    }
    return { parent, name, node };
  };
  const found = (p, follow = true) => { const { node } = walk(p, follow); if (!node) throw fail('ENOENT', p); return node; };
  const byFd = (fd) => { const n = open.get(fd); if (!n) throw fail('EBADF', String(fd)); return n; };
  const stats = (n, o) => {
    const big = (v) => (o?.bigint ? BigInt(v) : v);
    return {
      dev: big(1), ino: big(n.ino), uid: n.uid, nlink: n.nlink, size: n.data.length, mtimeMs: n.mtimeMs,
      mode: ({ dir: 0o40000, file: 0o100000, link: 0o120000 })[n.type] | n.mode,
      isFile: () => n.type === 'file', isDirectory: () => n.type === 'dir', isSymbolicLink: () => n.type === 'link',
    };
  };

  // A node made on a mount without owners gets that mount's owner and mode.
  const onMount = (node, parent) => {
    if (!parent.mount) return;
    Object.assign(node, { mount: parent.mount, uid: parent.mount.uid, mode: parent.mount.mode });
  };

  const calls = {
    fchmodSync(fd, mode) { const n = byFd(fd); if (!n.mount) n.mode = mode & 0o777; },
    fchownSync(fd, owner) { const n = byFd(fd); if (n.mount) throw fail('EPERM', 'fchown'); n.uid = owner; },
    rmdirSync(p) {
      const at = walk(p, false);
      if (!at.node) throw fail('ENOENT', p);
      if (at.node.entries.size) throw fail('ENOTEMPTY', p);
      at.parent.entries.delete(at.name);
    },
    statfsSync(p) { const n = found(p); return { type: n.mount?.type ?? n.fsType ?? 0xef53 }; },
    openSync(p, flags = 0, mode = 0o666) {
      if (typeof flags === 'string') flags = ({ r: 0, w: C.O_WRONLY | C.O_CREAT, wx: C.O_WRONLY | C.O_CREAT | C.O_EXCL })[flags];
      const nofollow = (flags & C.O_NOFOLLOW) !== 0;
      const at = walk(p, !nofollow);
      let node = at.node;
      if (node && (flags & C.O_CREAT) && (flags & C.O_EXCL)) throw fail('EEXIST', p);
      if (!node) {
        if (!(flags & C.O_CREAT) || !at.parent) throw fail('ENOENT', p);
        node = make('file', mode & 0o777 & ~0o022);
        onMount(node, at.parent);
        at.parent.entries.set(at.name, node);
      }
      if ((flags & C.O_DIRECTORY) && node.type !== 'dir') throw fail('ENOTDIR', p);
      if (node.type === 'link') throw fail('ELOOP', p);
      fs.opened.push(node);
      open.set(nextFd, node);
      return nextFd++;
    },
    closeSync(fd) { byFd(fd); open.delete(fd); },
    fstatSync: (fd, o) => stats(byFd(fd), o),
    statSync: (p, o) => stats(found(p), o),
    lstatSync: (p, o) => stats(found(p, false), o),
    mkdirSync(p, o) {
      const at = walk(p, false);
      if (at.node) throw fail('EEXIST', p);
      if (!at.parent) throw fail('ENOENT', p);
      const node = make('dir', (o?.mode ?? 0o777) & ~0o022);
      onMount(node, at.parent);
      at.parent.entries.set(at.name, node);
    },
    readdirSync(p, o) {
      const n = found(p);
      if (n.type !== 'dir') throw fail('ENOTDIR', p);
      const names = [...n.entries.keys()].sort();
      return o?.withFileTypes ? names.map((name) => ({ name, isDirectory: () => n.entries.get(name).type === 'dir' })) : names;
    },
    renameSync(from, to) {
      const a = walk(from, false), b = walk(to, false);
      if (!a.node || !b.parent) throw fail('ENOENT', from);
      a.parent.entries.delete(a.name);
      b.parent.entries.set(b.name, a.node);
    },
    unlinkSync(p) {
      const at = walk(p, false);
      if (!at.node) throw fail('ENOENT', p);
      at.node.nlink--;
      at.parent.entries.delete(at.name);
    },
    writeSync(fd, bytes, offset = 0, length = bytes.length - offset) {
      const n = byFd(fd);
      n.data = Buffer.concat([n.data, bytes.subarray(offset, offset + length)]);
      return length;
    },
    readSync(fd, buffer, offset, length, position) { return byFd(fd).data.copy(buffer, offset, position, position + length); },
    readFileSync(p, encoding) {
      const n = typeof p === 'number' ? byFd(p) : found(p);
      return encoding ? n.data.toString(encoding) : Buffer.from(n.data);
    },
    writeFileSync(p, data) {
      if (typeof p === 'number') { byFd(p).data = Buffer.from(data); return; }
      const fd = calls.openSync(p, C.O_WRONLY | C.O_CREAT, 0o600);
      byFd(fd).data = Buffer.from(data);
      calls.closeSync(fd);
    },
    fsyncSync(fd) { byFd(fd); },
    symlinkSync(target, p) {
      const at = walk(p, false);
      const n = make('link', 0o777);
      n.target = target;
      at.parent.entries.set(at.name, n);
    },
    realpathSync: (p) => (found(p), p),
  };
  for (const [name, call] of Object.entries(calls)) {
    fs[name] = (...args) => {
      fs.calls++;
      fs.hook?.(fs.calls, name);
      return call(...args);
    };
  }

  // Makes p and what is below it a mount that keeps no owners and modes (exFAT: every node looks like this).
  fs.ownerless = (p, { uid: owner = 1000, mode = 0o755, type = 0x2011bab0 } = {}) => {
    const mount = { uid: owner, mode, type };
    const down = (n) => { Object.assign(n, { mount, uid: owner, mode }); for (const c of n.entries?.values() ?? []) down(c); };
    down(found(p));
  };

  // The test's own hands on the tree: not counted, and never through the hook.
  fs.raw = calls;
  fs.openCount = () => open.size;
  fs.mkdirs = (p, mode = 0o755, owner = uid) => {
    let at = '';
    for (const part of p.split('/').filter(Boolean)) {
      at += `/${part}`;
      if (!walk(at, true).node) { calls.mkdirSync(at); const n = found(at); n.mode = mode; n.uid = owner; }
    }
  };
  // Every node below a path with its content, to show that nothing there changed.
  fs.tree = (p) => {
    const out = [];
    const down = (n, at) => {
      out.push([at, n.ino, n.type, n.uid, n.mode, n.data.toString('latin1')]);
      for (const [name, child] of n.entries ?? []) down(child, `${at}/${name}`);
    };
    down(found(p), p);
    return out;
  };
  fs.nodes = (p) => {
    const out = [];
    const down = (n) => { out.push(n); for (const c of n.entries?.values() ?? []) down(c); };
    down(found(p));
    return out;
  };
  return fs;
}
