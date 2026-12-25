// The app's source files, found by name, for tests that read their text.
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

export const ROOT = path.resolve(import.meta.dirname, '..', '..');
const under = (dir) => readdirSync(path.join(ROOT, dir), { recursive: true, withFileTypes: true }).filter((e) => e.isFile())
  .map((e) => path.relative(ROOT, path.join(e.parentPath, e.name)).replaceAll(path.sep, '/')).sort();
// Paths below the app folder, with forward slashes: the modules, the page and the tools.
export const MODULES = Object.freeze(under('src')), PAGE = Object.freeze(under('ui')), TOOLS = Object.freeze(under('tools'));
const PLACES = new Map();
for (const f of [...MODULES, ...PAGE, ...TOOLS]) {
  const name = path.posix.basename(f);
  if (PLACES.has(name)) throw new Error(`two source files are named ${name}`);
  PLACES.set(name, f);
}
export function where(name) {
  if (!PLACES.has(name)) throw new Error(`no source file is named ${name}`);
  return PLACES.get(name);
}
export const readRepo = (rel) => readFileSync(path.join(ROOT, rel), 'utf8');
export const source = (name) => readRepo(where(name));
