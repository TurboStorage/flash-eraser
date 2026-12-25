// Controller hardware specs for the hardware view. Public sources only. Every value carries its
// source; a missing value stays unknown rather than guessed.

const S = {
  e18Page: 'Vendor-P PS5018-E18 product page',
  vendorPTable: 'Vendor-P SSD controller table',
  e26Brochure: 'Vendor-P PS5026-E26 product brochure (Dec 2022)',
  hwcooling: 'HWCooling E26 article',
  igor: "Igor's Lab E26 teardown",
  e27tPage: 'Vendor-P PS5027-E27T product page',
  ssdTester: 'SSD-Tester drive tests',
  toms: "Tom's Hardware measurement",
};
const v = (value, source) => ({ value, source });

export const CONTROLLER_SPECS = Object.freeze({
  'Vendor-P E16': {
    partNumber: 'PS5016-E16', hostInterface: v('PCIe 4.0 x4', 'Vendor-P PS5016-E16 product brief'),
    nandSpeed: v('800 MT/s', S.hwcooling),
  },
  'Vendor-P E18': {
    partNumber: 'PS5018-E18',
    cpu: v('3x Arm Cortex-R5 + 2 CoXProcessor', S.e18Page),
    maxSeqRead: v('7,400 MB/s', S.e18Page), maxCapacity: v('8 TB', S.vendorPTable),
  },
  'Vendor-P E26': {
    partNumber: 'PS5026-E26', hostInterface: v('PCIe 5.0 x4', S.vendorPTable),
    process: v('TSMC 12 nm', S.e26Brochure), cpu: v('2x Arm Cortex-R5 + 3 CoXProcessor', S.igor),
    channels: v('8 channels, 32 chip enables', S.e26Brochure), nandSpeed: v('2400 MT/s', S.hwcooling),
    package: v('576-ball FCCSP, 16 x 16 mm', S.e26Brochure), maxSeqRead: v('14,000 MB/s', S.vendorPTable),
    thermalNote: v('Needs a heatsink; firmware throttles by dropping the PCIe link speed', 'Vendor-P / Corsair statements'),
  },
  'Vendor-P E27T': {
    partNumber: 'PS5027-E27T', hostInterface: v('PCIe 4.0 x4', S.e27tPage),
    dram: v('None (DRAM-less, uses Host Memory Buffer)', S.ssdTester),
    maxSeqRead: v('7,400 MB/s', S.e27tPage), maxCapacity: v('8 TB', S.e27tPage), operatingTemp: v('0 to 70 °C', S.e27tPage),
  },
});

export const SPEC_LABELS = Object.freeze({
  partNumber: 'Part number', hostInterface: 'Host interface', process: 'Chip process', cpu: 'Processor cores',
  channels: 'NAND channels', nandSpeed: 'NAND interface speed', dram: 'DRAM', ecc: 'Error correction',
  security: 'Security engines', package: 'Package', maxSeqRead: 'Rated max sequential read', maxCapacity: 'Max capacity supported',
  operatingTemp: 'Operating temperature', thermalNote: 'Thermal note',
});

export function controllerSpecs(model) {
  const spec = model ? CONTROLLER_SPECS[model] : null;
  if (!spec) return null;
  return { model, ...spec };
}

// Hardware view: published specs beside what this drive reports live.
export function hardwareView({ nvme, os, model }) {
  const front = nvme?.storageDriver?.hidesDrive ? `hidden by ${nvme.storageDriver.name}` : null;
  const id = nvme?.identifyController, ns = nvme?.identifyNamespace, f = nvme?.features || {};
  const hmbPreferredMiB = id?.hmbPreferred ? Math.round(id.hmbPreferred * 4096 / 1048576) : 0;
  const memory = !id ? 'unknown' : hmbPreferredMiB > 0 ? `No onboard DRAM likely: drive asks for ${hmbPreferredMiB} MiB of host memory (HMB)${f['Host Memory Buffer']?.enabled ? ', in use' : ''}` : 'Drive does not request host memory (usually means onboard DRAM)';
  const fmt = ns?.formats?.find(x => x.inUse);
  const ps = nvme?.powerStates || [];
  return {
    controller: controllerSpecs(model),
    live: {
      controllerModel: model ?? 'not in database',
      pciId: front ? front : os?.controller?.pci ? `${os.controller.pci.vendorId}:${os.controller.pci.deviceId}` : null,
      link: front ? front : os?.controller?.link ? `${os.controller.link.currentSpeed ?? '?'} x${os.controller.link.currentWidth ?? '?'}` : null,
      linkMax: front ? front : os?.controller?.link ? `${os.controller.link.maxSpeed ?? '?'} x${os.controller.link.maxWidth ?? '?'}` : null,
      linkDegraded: !front && os?.controller?.link && os.controller.link.currentWidth != null && os.controller.link.maxWidth != null ? (String(os.controller.link.currentSpeed) !== String(os.controller.link.maxSpeed) || Number(os.controller.link.currentWidth) < Number(os.controller.link.maxWidth)) : null,
      driver: os?.controller?.driver?.service ?? null,
      memory,
      capacityBytes: id?.totalCapacityBytes ?? null,
      sectorSize: fmt ? `${fmt.lbaBytes} bytes${fmt.metadataBytes ? ` + ${fmt.metadataBytes} metadata` : ''}` : null,
      formatsAvailable: ns?.formats?.map(x => x.lbaBytes).join(', ') ?? null,
      namespaces: id?.namespaces ?? null,
      nvmeVersion: id?.version ?? null,
      firmware: id?.firmware ?? null, firmwareSlots: id?.firmwareUpdates?.slots ?? null,
      writeCache: f['Volatile Write Cache'] ? (f['Volatile Write Cache'].enabled ? 'on' : 'off') : null,
      powerStates: ps.length ? `${ps.length} states, ${ps[0].maxWatts} W max` : null,
      warningTemp: id?.warningTempK ? `${id.warningTempK - 273} °C` : null, criticalTemp: id?.criticalTempK ? `${id.criticalTempK - 273} °C` : null,
      encryptionCommands: id ? (id.oacs.securitySendReceive ? 'yes (TCG Opal/Pyrite possible)' : 'no') : null,
      nand: 'not read yet (needs the vendor flash-ID command)',
    },
  };
}
