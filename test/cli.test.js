import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const bin = fileURLToPath(new URL('../bin/sinktrace.js', import.meta.url));
const root = mkdtempSync(join(tmpdir(), 'sinktrace-cli-'));
const app = join(root, 'app');
mkdirSync(join(app, '.git'), { recursive: true });
mkdirSync(join(root, 'empty'));
writeFileSync(join(app, '.git', 'HEAD'), `${'a'.repeat(40)}\n`);
writeFileSync(join(app, 'SECURITY.md'), 'Write to security@example.com\n');
writeFileSync(join(app, 'server.js'), "app.get('/', (req, res) => res.redirect(req.query.to /* \u001b[31m ``` */));\n");
const run = (...args) => spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8', cwd: root });

test('exit codes: findings at the chosen level fail, errors are different', () => {
  assert.equal(run('app').status, 0); // medium is below the default level
  assert.equal(run('app', '--fail-on', 'medium').status, 1);
  assert.equal(run('app', '--fail-on', 'none').status, 0);
  assert.equal(run('empty').status, 2);
  assert.equal(run('missing').status, 2);
  assert.equal(run('app', '--format', 'xml').status, 2);
  assert.equal(run('app', '--fail-on', 'severe').status, 2);
});

test('text output never carries control characters from the scanned code', () => {
  const { stdout } = run('app');
  assert.match(stdout, /MEDIUM {2}open-redirect \(CWE-601\) {2}server\.js:1/);
  assert.doesNotMatch(stdout, /\u001b/);
});

test('SARIF has relative locations and the data path', () => {
  const out = join(root, 'out', 'result.sarif');
  assert.equal(run('app', '--format', 'sarif', '--out', out).status, 0);
  assert.ok(existsSync(out));
  const [result] = JSON.parse(readFileSync(out, 'utf8')).runs[0].results;
  assert.equal(result.ruleId, 'open-redirect');
  assert.equal(result.locations[0].physicalLocation.artifactLocation.uri, 'app/server.js');
  assert.ok(result.codeFlows[0].threadFlows[0].locations.length >= 2);
});

test('the report draft names the commit and the policy, and keeps code inside its block', () => {
  const { stdout } = run('app', '--format', 'markdown');
  assert.match(stdout, /commit a{40}/);
  assert.match(stdout, /read `SECURITY\.md` first/);
  assert.match(stdout, /````\n/);
  assert.match(stdout, /To be written by you/);
});

test('JSON output is parseable', () => {
  assert.equal(JSON.parse(run('app', '--format', 'json').stdout).findings.length, 1);
});
