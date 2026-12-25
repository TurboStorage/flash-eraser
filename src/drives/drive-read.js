// What the page, the planner and the job runner read from a SAS drive, or from a SATA drive behind a USB adapter.
// Read only. SAS: the SCSI layers' own open and commands. USB: IDENTIFY DEVICE through SAT, taken by the SATA layers.
import { discover } from './devices.js';
import { decodeAtaErase, decodeAtaIdentify } from '../ata/ata.js';
import { linuxSystem } from '../linux/linux-scsi-io.js';
import { windowsSystem } from '../windows/win-scsi-io.js';
import { readScsiFacts } from '../scsi/scsi-job.js';
import { createLinuxAtaIo } from '../linux/linux-ata-io.js';
import { ataHelperScript, openWindowsAtaHelper } from '../windows/win-ata-io.js';
import { ensureJobFolder } from '../windows/win-ata-store.js';

// The observation planErase takes (scsiErase) and identifySerialOf reads (scsi.identifySerial).
export async function readSasDrive(device, { platform, deps = {} } = {}) {
  const system = platform === 'linux' ? linuxSystem(deps) : windowsSystem({ ...deps, serial: device.serial ?? null });
  try {
    const scsi = await readScsiFacts(system, device);
    return { status: 'reported', scsi, scsiErase: { support: scsi.support, media: scsi.media, units: scsi.units } };
  } catch (e) { return { status: 'unavailable', reason: String(e?.message ?? e) }; }
}

async function linuxIdentify(device, deps) {
  const io = createLinuxAtaIo({ devicePath: device.path, store: null, showPassword: null, ...deps });
  await io.open({ readOnly: true });
  try { const o = await io.identify(); return o.ioctlOk === true && o.data?.length === 512 ? o.data : null; } finally { await io.close(); }
}

async function windowsIdentify(device, { openHelper = openWindowsAtaHelper, helperScript = ataHelperScript, ensureFolder = ensureJobFolder } = {}) {
  const m = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device.path || '');
  if (!m) return null;
  const session = await openHelper(helperScript({ disk: Number(m[1]), serial: String(device.serial || device.reportedUniqueId || '').trim(), folder: ensureFolder() }));
  try { return session.info.identify ? Buffer.from(session.info.identify, 'base64') : null; } finally { await session.close(); }
}

// The same shape as an ata-query.js observation (sections.identify, ataErase), or { status: 'unavailable' } when the
// adapter does not pass a whole IDENTIFY with a good checksum: the drive is then read as a USB disk, as before.
export async function readUsbAta(device, { platform, deps = {} } = {}) {
  const no = (reason) => ({ status: 'unavailable', reason });
  try {
    const data = await (platform === 'linux' ? linuxIdentify : windowsIdentify)(device, deps);
    if (!data || data.length !== 512) return no('the USB adapter does not pass ATA IDENTIFY DEVICE');
    const identify = decodeAtaIdentify(data);
    if (identify.blank || identify.packetDevice || identify.incomplete || identify.checksum !== 'ok') return no('the USB adapter does not pass a whole ATA IDENTIFY DEVICE with a good checksum');
    const words = new Uint16Array(256);
    for (let i = 0; i < 256; i++) words[i] = data.readUInt16LE(i * 2);
    return { status: 'reported', source: 'ATA IDENTIFY DEVICE through the USB adapter (SAT), read only', sections: { identify: { status: 'reported', identify } }, errors: {}, hiddenArea: null, ataErase: decodeAtaErase(words) };
  } catch (e) { return no(String(e?.message ?? e)); }
}

export { discover };
