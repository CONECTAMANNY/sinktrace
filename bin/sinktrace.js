#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { parseArgs } from 'node:util';
import { scan, SEVERITIES } from '../src/index.js';
import { commitOf, policyOf } from '../src/project.js';
import { toMarkdown, toSarif, toText } from '../src/report.js';

const HELP = `Usage: sinktrace [folder or file] [options]

Finds paths from client input to dangerous operations in JavaScript and TypeScript.
It reads the code and never runs it. Use it on code you own or may review.

Options:
  --format <f>        text (default), json, sarif or markdown (report drafts)
  -o, --out <file>    Write the result to a file
  --fail-on <level>   Exit with 1 from this severity: low, medium, high (default), critical, none
  --exclude <path>    Skip a folder or file, relative to the scanned folder (repeatable)
  --include-tests     Also analyze tests, examples, demos and fixtures
  -h, --help          Show this help

Exit codes: 0 nothing at that level, 1 findings, 2 the scan could not run.
Silence one line with a comment: // sinktrace-ignore: reason
`;

try {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      format: { type: 'string', default: 'text' },
      out: { type: 'string', short: 'o' },
      'fail-on': { type: 'string', default: 'high' },
      exclude: { type: 'string', multiple: true, default: [] },
      'include-tests': { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    process.stdout.write(HELP);
  } else {
    if (positionals.length > 1) throw new Error('give one folder or file');
    if (!['text', 'json', 'sarif', 'markdown'].includes(values.format)) throw new Error(`unknown format: ${values.format}`);
    const threshold = values['fail-on'] === 'none' ? Infinity : SEVERITIES.indexOf(values['fail-on']);
    if (threshold < 0) throw new Error(`unknown severity: ${values['fail-on']}`);
    const target = positionals[0] ?? '.';
    if (!existsSync(target)) throw new Error(`not found: ${target}`);

    const result = scan(target, { includeTests: values['include-tests'], exclude: values.exclude });
    // A scan that read nothing must not look like a clean one.
    if (!result.files) throw new Error('no JavaScript or TypeScript files to analyze');

    let output;
    if (values.format === 'json') output = `${JSON.stringify(result, null, 2)}\n`;
    else if (values.format === 'sarif') {
      const prefix = relative(process.cwd(), result.root).split(sep).join('/');
      output = `${JSON.stringify(toSarif(result, { prefix: prefix && !prefix.startsWith('..') ? `${prefix}/` : '' }), null, 2)}\n`;
    } else if (values.format === 'markdown') output = toMarkdown(result, { commit: commitOf(result.root), policy: policyOf(result.root) });
    else output = toText(result);

    if (values.out) {
      mkdirSync(dirname(resolve(values.out)), { recursive: true });
      writeFileSync(values.out, output);
      process.stderr.write(`${result.findings.length} findings in ${result.files} files -> ${values.out}\n`);
    } else process.stdout.write(output);

    if (result.findings.some((f) => SEVERITIES.indexOf(f.severity) >= threshold)) process.exitCode = 1;
  }
} catch (err) {
  console.error(`error: ${err.message}`);
  process.exitCode = 2;
}
