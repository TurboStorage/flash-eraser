// Partition types and names that boot and system partitions carry, on any disk. One list for Windows and Linux.
// GPT types are lowercase GUIDs, MBR types are numbers.
// The Microsoft Reserved partition is not listed: Windows puts one on every GPT disk it initializes, data disks included.

export const SYSTEM_GPT_TYPES = Object.freeze({
  'c12a7328-f81f-11d2-ba4b-00a0c93ec93b': 'EFI system partition',
  '21686148-6449-6e6f-744e-656564454649': 'BIOS boot partition',
  'bc13c2ff-59e6-4262-a352-b275fd6f7172': 'Linux extended boot partition',
  '4f68bce3-e8cd-4db1-96e7-fbcaf984b709': 'Linux root partition',
  '44479540-f297-41b2-9af7-d131d5f0458a': 'Linux root partition',
  'b921b045-1df0-41c3-af44-4c6f280d3fae': 'Linux root partition',
  '8484680c-9521-48c6-9c11-b0720656f69e': 'Linux /usr partition',
  '0657fd6d-a4ab-43c4-84e5-0933c84b4f4f': 'Linux swap partition',
  'de94bba4-06d1-4d40-a16a-bfd50179d6ac': 'Windows recovery partition',
  'fe3a2a5d-4f32-41a7-b725-accc3285a309': 'ChromeOS kernel partition',
});
export const SYSTEM_MBR_TYPES = Object.freeze({
  0xef: 'EFI system partition',
  0x27: 'Windows recovery partition',
  0x82: 'Linux swap partition',
});
// File system labels and partition names installers give to boot and system partitions, compared trimmed, without case.
export const SYSTEM_LABELS = Object.freeze(['efi', 'esp', 'efi system partition', 'uefi', 'boot', 'bootfs', 'system', 'system reserved', 'system-boot', 'recovery', 'root', 'rootfs', 'cloudimg-rootfs']);

const nameOf = (p) => (typeof p.type === 'number' ? SYSTEM_MBR_TYPES[p.type] : SYSTEM_GPT_TYPES[p.type]) ?? null;

// What a disk's partitions say about an operating system on it, for the notice shown before an erase. It never refuses.
// partitions: [{ name, type, active, labels }]; type is a lowercase GPT GUID, an MBR number, or null when it could not
// be read; labels holds the file system label and the partition name. Returns null when nothing was found, else
// { title, found }: one sentence, and one line for each partition and boot entry.
// bootEntries: the names of this PC's firmware boot entries that point to the disk.
export function systemNotice(partitions, bootEntries = []) {
  const entries = bootEntries.map((name) => `This PC has a boot entry for this drive (${name}).`);
  const found = [], types = new Set();
  for (const p of partitions ?? []) {
    const what = nameOf(p);
    const label = (p.labels ?? []).find((l) => typeof l === 'string' && SYSTEM_LABELS.includes(l.trim().toLowerCase()));
    if (p.type != null) types.add(p.type);
    if (what) found.push(`${p.name}: ${what}`);
    else if (p.active === true) found.push(`${p.name}: marked as the active (boot) partition`);
    else if (label) found.push(`${p.name}: labeled "${label.trim()}"`);
    else if (p.type == null) found.push(`${p.name}: its type could not be read`);
  }
  if (!found.length) return entries.length ? { title: entries[0], found: entries.slice(1) } : null;
  const named = [...types].map((type) => nameOf({ type }));
  // Only these types belong to one system alone. An EFI, swap or Microsoft Reserved partition can come from any of them.
  const windows = named.includes('Windows recovery partition');
  const linux = named.some((n) => n === 'Linux root partition' || n === 'Linux /usr partition');
  const system = windows && linux ? 'Windows and Linux installations' : windows ? 'a Windows installation' : linux ? 'a Linux installation' : null;
  const onlyUnknown = found.every((f) => f.endsWith('its type could not be read'));
  const title = system ? `This drive appears to hold ${system}.` : onlyUnknown ? 'This drive has a partition of unknown type.' : 'This drive may hold an operating system or its start-up files.';
  return { title, found: [...found, ...entries] };
}
