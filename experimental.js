// Label for a route the drive reports support for, where the route has not run on a real drive of that kind.
// The route stays selectable and runs; the label is shown on the choice, the confirmation, the report and the certificate.
export const EXPERIMENTAL_NOTICE = Object.freeze({
  nvme: 'Experimental: not yet proven on a real drive',
  sata: 'Experimental: not yet proven on a real SATA drive',
  sas: 'Experimental: not yet proven on a real SAS drive',
});

export function experimentalNotice(family = 'nvme') {
  if (!Object.hasOwn(EXPERIMENTAL_NOTICE, family)) throw new RangeError(`experimental family: ${family}`);
  return EXPERIMENTAL_NOTICE[family];
}
