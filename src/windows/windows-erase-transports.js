// NVMe secure erase (Format NVM) that the Windows NVMe driver builds from a standard request.
// Format NVM that StorNVMe builds from SCSI SANITIZE when the drive lacks the matching Sanitize action (win-format.js).
// sanitize: the win-erase.js method with the same CDB; sanicapBit: the action that must be absent; ses: Format CDW10 bits 11:9.
export const TRANSLATED_FORMAT_METHODS = Object.freeze({
  'win-format-user-data': Object.freeze({ sanitize: 'sanitize-block', sanicapBit: 2, sanicapKey: 'blockErase', ses: 1 }),
  'win-format-crypto': Object.freeze({ sanitize: 'sanitize-crypto', sanicapBit: 1, sanicapKey: 'cryptoErase', ses: 2 }),
});
// The stornvme.sys versions the translation was read from: revisions 7920 and 10248, whose translation, namespace data
// and refusals are the same instructions. Another version may translate differently, so it is labelled. On hardware,
// revision 7920 ran once, on one drive (docs/HARDWARE-VALIDATION.md).
export const STORNVME_BRANCH = Object.freeze({ build: 26100, minRevision: 10248, revisions: Object.freeze([7920]), text: '10.0.26100, revision 7920 or from 10248 on' });
export const analysedStornvme = (d) => d?.major === 10 && d.build === STORNVME_BRANCH.build && (d.revision >= STORNVME_BRANCH.minRevision || STORNVME_BRANCH.revisions.includes(d.revision));
// The same conditions the script re-checks before it writes anything. An unread field is "not known", never a yes.
export function translatedFormatSupport(methodId, { device, identifyController: id, identifyNamespace: ns } = {}) {
  const m = Object.hasOwn(TRANSLATED_FORMAT_METHODS, methodId) ? TRANSLATED_FORMAT_METHODS[methodId] : null;
  if (!m) throw new RangeError('method');
  const no = (reason, supported = false) => ({ supported, reason });
  if (String(device?.bus ?? '').toLowerCase() !== 'nvme') return no('this route needs a directly attached NVMe disk on StorNVMe');
  if (!id) return no('Identify Controller not read', null);
  if (typeof id.sanicap?.[m.sanicapKey] !== 'boolean') return no('Sanitize capabilities (SANICAP) not read', null);
  if (id.sanicap[m.sanicapKey]) return no('the drive reports the matching Sanitize action, which Windows sends instead; use the Sanitize method');
  if (id.oacs?.formatNvm !== true) return no('controller does not report NVMe secure erase (OACS bit 1)');
  if (m.ses === 2 && id.fna?.cryptoEraseSupported !== true) return no('controller does not report NVMe secure erase with crypto erase (FNA bit 2)');
  if (id.namespaces !== 1) return no('this route is for drives with one namespace');
  if (!Number.isInteger(id.cmic)) return no('CMIC controller-sharing information not read', null);
  if (id.cmic & 2) return no('shared controller (CMIC bit 1)');
  if (!ns || !Number.isInteger(ns.currentFormat)) return no('Identify Namespace 1 not read', null);
  if (ns.currentFormat > 15) return no('the current LBA format index is above 15; StorNVMe passes only its low 4 bits');
  const cur = Array.isArray(ns.formats) ? ns.formats.find((f) => f?.index === ns.currentFormat) : null;
  if (!Number.isInteger(cur?.metadataBytes) || !Number.isInteger(ns.protectionInformation)) return no('namespace metadata or protection information not read', null);
  if (cur.metadataBytes !== 0) return no('current LBA format carries metadata bytes');
  if (ns.protectionInformation & 7) return no('end-to-end protection information is enabled on the namespace');
  return { supported: true, lbaf: ns.currentFormat };
}
