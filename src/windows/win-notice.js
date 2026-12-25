// What the Windows drive list reads for the operating-system notice (system-partitions.js): GPT partition names from the
// drive layout, and this PC's firmware boot entries. Read only: no disk and no firmware variable is written. A read
// that fails is reported as failed, so that the notice can say so.
import path from 'node:path';
import { APP_ROOT, appKoffi } from '../server/app-data.js';
import { systemNotice, BOOT_ENTRIES_UNREAD, NAMES_UNREAD } from '../drives/system-partitions.js';

const EFI_GLOBAL = '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}';
const ZERO_GUID = '00000000-0000-0000-0000-000000000000';
const bare = (guid) => String(guid ?? '').replace(/[{}]/g, '').toLowerCase();
// EFI_GUID bytes: the first three fields are little-endian.
const guidText = (b) => {
  const hex = (from, to) => Buffer.from(b.subarray(from, to)).toString('hex'), le = (from, to) => Buffer.from(b.subarray(from, to)).reverse().toString('hex');
  return `${le(0, 4)}-${le(4, 6)}-${le(6, 8)}-${hex(8, 10)}-${hex(10, 16)}`;
};

// EFI_LOAD_OPTION (UEFI 2.10, 3.1.3): Attributes UINT32, FilePathListLength UINT16, Description CHAR16 zero-terminated,
// then the device path list. The hard drive node (10.3.5.1; type 4, subtype 1, 42 bytes) holds the partition number at
// byte 4, the signature at byte 24 and the signature type at byte 41 (1: MBR, 2: GPT).
// Returns { active, description, partition } or null; partition is null when the entry names no hard drive partition.
export function parseBootEntry(v) {
  if (!Buffer.isBuffer(v) || v.length < 8) return null;
  let at = 6;
  while (at + 1 < v.length && v.readUInt16LE(at) !== 0) at += 2;
  if (at + 1 >= v.length) return null;
  const description = v.toString('utf16le', 6, at).replace(/[\p{Cc}\p{Cf}]/gu, '').trim().slice(0, 120) || 'no description';
  at += 2;
  const end = at + v.readUInt16LE(4);
  if (end > v.length) return null;
  let partition = null;
  while (at + 4 <= end && !partition) {
    const type = v[at], sub = v[at + 1], size = v.readUInt16LE(at + 2);
    if (size < 4 || at + size > end || (type === 0x7f && sub === 0xff)) break;
    if (type === 4 && sub === 1 && size >= 42) {
      if (v[at + 41] === 2) partition = { guid: guidText(v.subarray(at + 24, at + 40)) };
      else if (v[at + 41] === 1) partition = { signature: v.readUInt32LE(at + 24), number: v.readUInt32LE(at + 4) };
    }
    at += size;
  }
  return { active: (v.readUInt32LE(0) & 1) !== 0, description, partition };
}

// The active entries of BootOrder that name a partition: { entries, unread }. read(name): the variable's bytes, null when
// there is no such variable; it throws when the variable cannot be read. unread: at least one could not be read or understood.
export function bootEntries(read) {
  const entries = [];
  let order, unread = false;
  try { order = read('BootOrder'); } catch { return { entries, unread: true }; }
  for (let at = 0; order && at + 1 < order.length && entries.length < 64; at += 2) {
    try {
      const bytes = read(`Boot${order.readUInt16LE(at).toString(16).toUpperCase().padStart(4, '0')}`);
      if (!bytes) continue;
      const entry = parseBootEntry(bytes);
      if (!entry) unread = true;
      else if (entry.active && entry.partition) entries.push(entry);
    } catch { unread = true; }
  }
  return { entries, unread };
}

// DRIVE_LAYOUT_INFORMATION_EX (winioctl.h, SDK 10.0.26100): PartitionStyle at byte 0 (1: GPT), PartitionCount at 4, then
// 144-byte PARTITION_INFORMATION_EX entries from byte 48; PartitionNumber at byte 24 of an entry and the GPT Name
// (WCHAR[36]) at byte 72. Returns a Map of partition number to name, empty for anything else.
export function parseGptNames(b) {
  const names = new Map();
  if (!Buffer.isBuffer(b) || b.length < 48 || b.readUInt32LE(0) !== 1) return names;
  const count = Math.min(b.readUInt32LE(4), Math.floor((b.length - 48) / 144));
  for (let i = 0; i < count; i++) {
    const at = 48 + i * 144, number = b.readUInt32LE(at + 24);
    const name = b.toString('utf16le', at + 72, at + 144).split('\0')[0].replace(/[\p{Cc}\p{Cf}]/gu, '').trim();
    if (number && name) names.set(number, name);
  }
  return names;
}

// One Get-Disk row of the inventory script as systemNotice takes it. names: null when they could not be read.
export function noticeFor(disk, { entries = [], entriesUnread = false, names = new Map() } = {}) {
  const unread = [entriesUnread ? BOOT_ENTRIES_UNREAD : null, names === null ? NAMES_UNREAD : null].filter(Boolean);
  if (!Array.isArray(disk?.Partitions)) return systemNotice(null, [], unread);
  const style = String(disk.PartitionStyle ?? '').toUpperCase();
  const parts = disk.Partitions.map((p) => {
    const gpt = bare(p.GptType), mbr = Number(p.MbrType);
    const type = style === 'MBR' ? (Number.isInteger(mbr) && mbr > 0 ? mbr : null) : (gpt && gpt !== ZERO_GUID ? gpt : null);
    return { name: `partition ${p.Number}`, type, active: style === 'MBR' && p.IsActive === true,
      labels: [p.Label, names?.get(p.Number)].filter((l) => typeof l === 'string' && l) };
  });
  const here = (e) => disk.Partitions.some((p) => (e.partition.guid
    ? style === 'GPT' && bare(p.Guid) === e.partition.guid
    : style === 'MBR' && e.partition.signature !== 0 && Number(disk.Signature) === e.partition.signature && p.Number === e.partition.number));
  return systemNotice(parts, entries.filter(here).map((e) => e.description), unread);
}

// The kernel32 and advapi32 calls, bound once. Binding calls nothing.
const bound = new Map();
export function bindFirmwareApi(root = APP_ROOT) {
  if (bound.has(root)) return bound.get(root);
  const koffi = appKoffi(root, 'the notice cannot be read');
  const system32 = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32');
  const kernel = koffi.load(path.join(system32, 'kernel32.dll')), advapi = koffi.load(path.join(system32, 'advapi32.dll'));
  const api = {
    open: kernel.func('intptr_t __stdcall CreateFileW(str16 name, uint32_t access, uint32_t share, void *sa, uint32_t disposition, uint32_t flags, void *template)'),
    control: kernel.func('int __stdcall DeviceIoControl(intptr_t handle, uint32_t code, void *in, uint32_t inLength, _Out_ uint8_t *out, uint32_t outLength, _Out_ uint32_t *returned, void *overlapped)'),
    close: kernel.func('int __stdcall CloseHandle(intptr_t handle)'),
    error: kernel.func('uint32_t __stdcall GetLastError()'),
    process: kernel.func('intptr_t __stdcall GetCurrentProcess()'),
    variable: kernel.func('uint32_t __stdcall GetFirmwareEnvironmentVariableW(str16 name, str16 guid, _Out_ uint8_t *value, uint32_t size)'),
    token: advapi.func('int __stdcall OpenProcessToken(intptr_t process, uint32_t access, _Out_ intptr_t *token)'),
    privilege: advapi.func('int __stdcall LookupPrivilegeValueW(str16 system, str16 name, _Out_ uint8_t *luid)'),
    adjust: advapi.func('int __stdcall AdjustTokenPrivileges(intptr_t token, int disableAll, uint8_t *state, uint32_t length, void *previous, void *returned)'),
  };
  bound.set(root, api);
  return api;
}

// GetFirmwareEnvironmentVariableW: 1 (ERROR_INVALID_FUNCTION) on a PC started through BIOS, which has no such variables;
// 203 (ERROR_ENVVAR_NOT_FOUND) when the variable does not exist.
const NO_VARIABLE = new Set([1, 203]);

// This PC's boot entries, as bootEntries gives them. Needs an administrator (SeSystemEnvironmentPrivilege); without it
// they are unread.
export function readBootEntries(api = bindFirmwareApi) {
  try {
    const k = api();
    const token = [0];
    // TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY.
    if (!k.token(k.process(), 0x28, token)) return { entries: [], unread: true };
    try {
      // TOKEN_PRIVILEGES with one entry: PrivilegeCount, LUID, SE_PRIVILEGE_ENABLED.
      const state = Buffer.alloc(16), luid = Buffer.alloc(8);
      if (!k.privilege(null, 'SeSystemEnvironmentPrivilege', luid)) return { entries: [], unread: true };
      state.writeUInt32LE(1, 0); luid.copy(state, 4); state.writeUInt32LE(2, 12);
      k.adjust(token[0], 0, state, 0, null, null);
    } finally { k.close(token[0]); }
    return bootEntries((name) => {
      const value = Buffer.alloc(4096);
      const n = k.variable(name, EFI_GLOBAL, value, value.length), error = n ? 0 : k.error();
      if (n > 0 && n <= value.length) return value.subarray(0, n);
      if (NO_VARIABLE.has(error)) return null;
      throw new Error(`firmware variable ${name}: error ${error}`);
    });
  } catch { return { entries: [], unread: true }; }
}

// GPT partition names of one disk. The disk is opened without read or write access, which
// IOCTL_DISK_GET_DRIVE_LAYOUT_EX (70050h, FILE_ANY_ACCESS) allows without elevation. Null when it could not be read.
export async function readGptNames(diskNumber, api = bindFirmwareApi) {
  try {
    const k = api();
    const call = (fn, ...args) => new Promise((resolve, reject) => fn.async(...args, (error, result) => (error ? reject(error) : resolve(result))));
    const handle = await call(k.open, `\\\\.\\PhysicalDrive${diskNumber}`, 0, 3, null, 3, 0, null);
    if (Number(handle) === -1) return null;
    try {
      const out = Buffer.alloc(48 + 144 * 128), returned = [0];
      const ok = await call(k.control, handle, 0x70050, null, 0, out, out.length, returned, null);
      return ok ? parseGptNames(out.subarray(0, returned[0])) : null;
    } finally { k.close(handle); }
  } catch { return null; }
}

// The names of all disks of one listing, read side by side with one time limit for all of them; a disk that has not
// answered by then has null for its names. Its read goes on and closes its own handle, and no second one is started meanwhile.
const reading = new Map();
export async function readGptNamesAll(numbers, { read = readGptNames, limitMs = 1000 } = {}) {
  const names = new Map(numbers.map((n) => [n, null]));
  let timer, open = true;
  const all = numbers.map((n) => {
    let pending = reading.get(n);
    if (!pending) {
      pending = Promise.resolve().then(() => read(n)).catch(() => null).finally(() => reading.delete(n));
      reading.set(n, pending);
    }
    return pending.then((found) => { if (open) names.set(n, found); });
  });
  await Promise.race([Promise.all(all), new Promise((done) => { timer = setTimeout(done, limitMs); })]);
  open = false;
  clearTimeout(timer);
  return names;
}

// The boot entries, read once in a process; a read that failed is tried again at the next listing.
let known = null;
export function cachedBootEntries(read = readBootEntries) {
  if (known) return known;
  const now = read();
  if (!now.unread) known = now;
  return now;
}
