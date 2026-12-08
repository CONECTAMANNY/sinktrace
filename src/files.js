// Which files of a project are analyzed. Symbolic links are never followed.
import { readdirSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const CODE = /\.([cm]?[jt]s|[jt]sx)$/i;
const GENERATED = /(\.min\.js|\.bundle\.js|\.d\.[cm]?ts)$/i;
const NEVER = new Set(['node_modules', 'bower_components', 'dist', 'build', 'out', 'coverage', 'vendor', '.git', '.next', '.nuxt', '.cache']);
// Code that is not deployed: bounty programs and maintainers routinely reject findings there.
const TEST_DIR = /^(tests?|__tests__|__mocks__|spec|e2e|cypress|fixtures?|examples?|demos?|benchmarks?)$/i;
const TEST_FILE = /\.(test|spec|e2e)\.[cm]?[jt]sx?$/i;
const MAX_BYTES = 1_000_000;

export function listFiles(root, { includeTests = false, exclude = [] } = {}) {
  if (statSync(root).isFile()) return { files: CODE.test(root) ? [root] : [], skipped: [] };
  const excluded = exclude.map((e) => e.split('\\').join('/').replace(/^\.\/|\/+$/g, ''));
  const name = (path) => relative(root, path).split(sep).join('/');
  const files = [];
  const skipped = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (excluded.includes(name(path))) continue;
      if (entry.isDirectory()) {
        if (!NEVER.has(entry.name) && (includeTests || !TEST_DIR.test(entry.name))) walk(path);
      } else if (entry.isFile() && CODE.test(entry.name) && !GENERATED.test(entry.name) && (includeTests || !TEST_FILE.test(entry.name))) {
        if (statSync(path).size > MAX_BYTES) skipped.push(name(path));
        else files.push(path);
      }
    }
  };
  walk(root);
  return { files: files.sort(), skipped };
}
