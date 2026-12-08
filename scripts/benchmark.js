// Known vulnerabilities of two deliberately vulnerable OWASP apps that must stay found.
// Usage: node scripts/benchmark.js <NodeGoat folder> <Juice Shop folder>
import assert from 'node:assert/strict';
import { scan } from '../src/index.js';

const EXPECTED = {
  NodeGoat: [
    'code-injection app/routes/contributions.js',
    'nosql-injection app/data/allocations-dao.js',
    'ssrf app/routes/research.js',
    'open-redirect app/routes/index.js',
  ],
  'Juice Shop': [
    'sql-injection routes/login.ts',
    'sql-injection routes/search.ts',
    'nosql-injection routes/showProductReviews.ts',
    'nosql-injection routes/trackOrder.ts',
    'path-traversal routes/fileServer.ts',
    'path-traversal routes/keyServer.ts',
    'ssrf routes/profileImageUrlUpload.ts',
    'open-redirect routes/redirect.ts',
  ],
};

const folders = process.argv.slice(2);
let missing = 0;
for (const [i, [app, expected]] of Object.entries(EXPECTED).entries()) {
  const start = Date.now();
  const { findings, files } = scan(folders[i], { exclude: ['data/static'] });
  const found = new Set(findings.map((f) => `${f.rule} ${f.file}`));
  const lost = expected.filter((e) => !found.has(e));
  missing += lost.length;
  console.log(`${app}: ${files} files, ${findings.length} findings, ${expected.length - lost.length}/${expected.length} known ones, ${Date.now() - start} ms`);
  for (const e of lost) console.log(`  MISSING ${e}`);
}
assert.equal(missing, 0);
