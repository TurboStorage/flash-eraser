// Test helper: a report without what differs between two runs of the same job by nature (ids, times, paths and how
// many of the random blocks collided).
export function normalized(report) {
  const out = JSON.parse(JSON.stringify(report));
  delete out.passwordFile?.path;
  for (const v of [out.verify, out.contentsCheck]) if (v) delete v.dataSamples;
  return JSON.parse(JSON.stringify(out).replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, 'JOB').replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/g, 'TIME'));
}
