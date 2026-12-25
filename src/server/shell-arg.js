// One argument of a command line that is printed for the operator to copy.
// Windows has no quoting that both cmd and PowerShell take literally, so text with other characters than these is left
// for the operator to type.
export function shellArg(value, platform = process.platform, placeholder = 'TYPE-THE-SERIAL-HERE') {
  const v = String(value);
  if (/^[\w./:-]+$/.test(v)) return v;
  if (platform !== 'win32') return `'${v.replace(/'/g, `'\\''`)}'`;
  return /^[\w ./:,-]+$/.test(v) ? `"${v}"` : placeholder;
}
