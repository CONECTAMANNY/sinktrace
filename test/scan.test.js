import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { scan } from '../src/index.js';
import { createProgram } from '../src/program.js';

function project(files) {
  const dir = mkdtempSync(join(tmpdir(), 'sinktrace-'));
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), content);
  }
  return dir;
}

const IMPORTS = `const { exec, execFile, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const axios = require('axios');
const mongoose = require('mongoose');
const db = require('./db');
`;
/** Rules reported for the body of an Express handler. */
const rulesFor = (body, name = 'app.js') =>
  scan(project({ [name]: `${IMPORTS}app.get('/', (req, res) => {\n${body}\n});\n` })).findings.map((f) => f.rule);

const CASES = {
  'command-injection': {
    bad: ['exec("ping " + req.query.host)', 'const { host } = req.query; exec(`ping ${host}`)', 'spawn("sh", ["-c", req.body.cmd], { shell: true })', 'spawn(req.query.bin)', 'spawn("/bin/bash", ["-c", "ping " + req.query.host])'],
    good: ['exec("ping localhost")', 'execFile("ping", ["-c", "1", req.query.host])', 'exec("sleep " + Number(req.query.s))', 'const cmds = { a: "ls" }; exec(cmds[req.query.c])'],
  },
  'code-injection': {
    bad: ['eval(req.body.expr)', 'new Function("a", req.query.body)', 'vm.runInNewContext(req.body.code)'],
    good: ['eval("1+1")', 'JSON.parse(req.body.data)', 'const eval = (x) => x; eval(req.body.expr)'],
  },
  'sql-injection': {
    bad: [
      'db.query("SELECT * FROM users WHERE id = " + req.params.id)',
      'const sql = `DELETE FROM t WHERE id = ${req.body.id}`; db.run(sql)',
      'db.query(req.body.statement)',
    ],
    good: [
      'db.query("SELECT * FROM users WHERE id = ?", [req.params.id])',
      'db.query("SELECT * FROM users WHERE id = " + parseInt(req.params.id, 10))',
      'cache.get(req.query.key)',
    ],
  },
  'path-traversal': {
    bad: ['fs.readFileSync("files/" + req.query.name)', 'fs.createReadStream(path.join(__dirname, req.params.file))', 'res.sendFile(req.query.file)'],
    good: ['fs.readFileSync("files/" + path.basename(req.query.name))', 'res.sendFile(req.query.file, { root: "public" })', 'fs.writeFileSync("log.txt", req.body.text)'],
  },
  ssrf: {
    bad: ['fetch(req.query.url)', 'axios.get(req.body.url + "/status")', 'fetch(`http://${req.query.host}/api`)', 'fetch(`${process.env.SCHEME}://${req.query.host}/api`)', 'fetch(`${process.env.SCHEME}//${req.query.host}`)', 'axios({ url: req.query.u })', 'const url = req.query.u; axios({ url })', 'const o = { url: req.query.u }; axios(o)'],
    good: ['axios({ method: "post", data: req.body })', 'const o = { url: "https://a.example/x", data: req.body }; axios(o)', 'fetch("https://api.example.com/users/" + req.query.id)', 'fetch(`${process.env.API}/items/${req.params.id}`)', 'fetch(`https://${process.env.HOST}/items/${req.params.id}`)', 'fetch(process.env.API + "?q=" + req.query.q)', 'axios.get("/local/" + req.query.p)'],
  },
  'open-redirect': {
    bad: ['res.redirect(req.query.next)', 'res.redirect(302, req.body.url)', 'res.redirect("//" + req.query.host)', 'res.redirect("/" + req.query.next)'],
    good: ['res.redirect("?page=" + req.query.p)', 'res.redirect("/users/" + req.params.id)', 'res.redirect("https://example.com/?q=" + req.query.q)', 'res.redirect("/home")'],
  },
  xss: {
    bad: ['res.send("<h1>" + req.query.name + "</h1>")', 'res.send(req.query.message)'],
    good: ['res.send("<h1>" + escapeHtml(req.query.name) + "</h1>")', 'res.send({ name: req.query.name })', 'res.json(req.body)'],
  },
  'nosql-injection': {
    bad: ['User.findOne({ name: req.body.name, password: req.body.password })', 'User.find(req.query)', 'items.find({ $where: "this.id == " + req.query.id })'],
    good: ['User.findOne({ name: String(req.body.name) })', 'list.find((x) => x.id === req.query.id)'],
  },
};

for (const [rule, { bad, good }] of Object.entries(CASES)) {
  test(`${rule}: reports the dangerous forms`, () => {
    for (const code of bad) assert.deepEqual(rulesFor(code), [rule], code);
  });
  test(`${rule}: stays quiet on the safe forms`, () => {
    for (const code of good) assert.deepEqual(rulesFor(code), [], code);
  });
}

test('follows values through functions, returns and files, in CommonJS and TypeScript', () => {
  const { findings } = scan(project({
    'routes.js': "const { run } = require('./lib/run');\nconst { build } = require('./lib/build');\nexports.ping = (req, res) => { const { host } = req.query; run(build(host)); };\n",
    'lib/build.js': "exports.build = (h) => 'ping ' + h;\n",
    'lib/run.js': "const cp = require('node:child_process');\nfunction run(command) { cp.execSync(command); }\nmodule.exports = { run };\n",
    'api.ts': "import { promises as fs } from 'fs';\nimport { load } from './store.js';\nexport async function GET(request: Request) {\n  const { searchParams } = new URL(request.url);\n  await load(searchParams.get('f'));\n}\n",
    'store.ts': "import { readFile } from 'node:fs/promises';\nexport const load = (name: string | null) => readFile(`data/${name}`);\n",
  }));
  assert.deepEqual(findings.map((f) => `${f.rule} ${f.file}:${f.line}`), ['command-injection lib/run.js:2', 'path-traversal store.ts:2']);
  const [command] = findings;
  assert.equal(command.path[0].file, 'routes.js');
  assert.equal(command.path[0].text, 'req.query');
  assert.equal(command.path.at(-1).file, 'lib/run.js');
});

test('understands destructured handlers, ctx, Lambda events and NestJS decorators', () => {
  const found = (code) => scan(project({ 'a.ts': `import { exec } from 'child_process';\n${code}\n` })).findings.length;
  assert.equal(found('export const h = ({ query }, res) => exec(query.cmd);'), 1);
  assert.equal(found('export const h = (ctx) => exec(ctx.request.body.cmd);'), 1);
  assert.equal(found('export const h = async (event) => exec(JSON.parse(event.body).cmd);'), 1);
  assert.equal(found('export class C { run(@Body() dto: any) { exec(dto.cmd); } }'), 1);
  // A parameter called differently, or a local object called req, is not client input.
  assert.equal(found('export const h = (config) => exec(config.body);'), 0);
  assert.equal(found('const req = { body: "ls" }; exec(req.body);'), 0);
});

test('a check nearby lowers the severity instead of hiding the finding', () => {
  const severity = (check) => scan(project({ 'a.js': `const fs = require('fs');\napp.get('/', (req, res) => {\n  const p = req.query.p;\n  ${check}\n  fs.readFileSync(p);\n});\n` })).findings[0].severity;
  assert.equal(severity(''), 'high');
  assert.equal(severity("if (!p.startsWith('/data/')) return;"), 'low');
  assert.equal(severity("if (p.includes('..')) return;"), 'medium');
  assert.equal(severity('if (!/^[a-z]+$/.test(p)) return;'), 'medium');
});

test('an allow list in a conditional removes the value', () => {
  assert.deepEqual(rulesFor('const ext = ["a", "b"].includes(req.query.e) ? req.query.e : "a"; fs.readFileSync("x." + ext)'), []);
});

test('comments suppress one line, and tests, examples and excluded folders are skipped', () => {
  const bad = "app.get('/', (req) => eval(req.body.x));\n";
  const dir = project({
    'a.js': `// sinktrace-ignore: sandboxed\n${bad}`,
    'test/b.js': bad,
    'c.test.js': bad,
    'examples/d.js': bad,
    'node_modules/e/index.js': bad,
    'gen/f.js': bad,
  });
  const result = scan(dir, { exclude: ['gen'] });
  assert.equal(result.findings.length, 0);
  assert.equal(result.suppressed, 1);
  assert.equal(result.files, 1);
  assert.equal(scan(dir, { includeTests: true }).findings.length, 4);
});

test('recursion and syntax errors do not stop the scan', () => {
  const result = scan(project({
    'a.js': "function f(x) { return x ? f(x + 1) : g(x); }\nfunction g(y) { return f(y); }\napp.get('/', (req) => eval(f(req.query.a)));\n",
    'broken.js': 'function (((',
  }));
  assert.deepEqual(result.unparsed, ['broken.js']);
  assert.equal(result.files, 2);
});

test('an ignore comment at the end of a line does not silence the next one', () => {
  const result = scan(project({ 'a.js': "app.get('/', (req) => {\n  eval(req.body.a); // sinktrace-ignore: reviewed\n  eval(req.body.b);\n});\n" }));
  assert.deepEqual(result.findings.map((f) => f.line), [3]);
  assert.equal(result.suppressed, 1);
});

test('files outside the scanned folder are not read through reference comments', () => {
  const dir = project({
    'outside.js': 'const secret = 1;\n',
    'app/a.js': '/// <reference path="../outside.js" />\n',
  });
  const { program } = createProgram([join(dir, 'app', 'a.js')]);
  assert.deepEqual(program.getSourceFiles().map((s) => s.fileName.split('/').pop()), ['a.js']);
});
