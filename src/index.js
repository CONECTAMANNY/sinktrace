// sinktrace: finds paths from client input to dangerous operations in JavaScript and TypeScript.
import { readFileSync, statSync } from 'node:fs';
import { dirname, relative, resolve, sep } from 'node:path';
import ts from 'typescript';
import { createBindings } from './bindings.js';
import { listFiles } from './files.js';
import { createProgram } from './program.js';
import { RULES, SEVERITIES } from './rules.js';
import { createSinks } from './sinks.js';
import { createTaint, step } from './taint.js';

export { RULES, SEVERITIES };

const MONGO = /(from\s+|require\(\s*)['"](mongoose|mongodb)['"]/;
const IGNORE = /(\/\/|\/\*)\s*sinktrace-ignore\b/;
// The line above only counts when it is a comment of its own.
const IGNORE_ABOVE = /^\s*(\/\/|\/\*)\s*sinktrace-ignore\b/;

/** Analyze a folder or a file. Reads the code and never runs it. */
export function scan(path, options = {}) {
  const target = resolve(path);
  const root = statSync(target).isFile() ? dirname(target) : target;
  const { files, skipped } = listFiles(target, options);
  const empty = { root, files: 0, skipped, findings: [], suppressed: 0 };
  if (!files.length) return empty;

  const { program, checker, sources } = createProgram(files);
  const bindings = createBindings(checker);
  const taint = createTaint(bindings, sources);
  const usesMongo = files.some((file) => MONGO.test(readFileSync(file, 'utf8')));
  const sinks = createSinks(bindings, taint, usesMongo);

  const name = (file) => relative(root, resolve(file)).split(sep).join('/');
  const findings = [];
  let suppressed = 0;

  for (const source of sources) {
    const lines = source.text.split('\n');
    const visit = (node) => {
      const found = sinks.check(node);
      if (found) {
        const at = step(node);
        if (IGNORE.test(lines[at.line - 1] ?? '') || IGNORE_ABOVE.test(lines[at.line - 2] ?? '')) suppressed++;
        else {
          const rule = RULES[found.rule];
          const last = found.trace[found.trace.length - 1];
          // The sink itself closes the path: do not list its line twice.
          const repeated = found.trace.length > 1 && last.file === at.file && last.line === at.line;
          const trace = repeated ? found.trace.slice(0, -1) : found.trace;
          findings.push({
            rule: found.rule,
            severity: found.severity ?? rule.severity,
            cwe: rule.cwe,
            title: rule.title,
            fix: rule.fix,
            note: found.note,
            file: name(at.file),
            line: at.line,
            column: at.column,
            code: lines[at.line - 1].trim().slice(0, 160),
            path: [...trace, at].map((s) => ({ ...s, file: name(s.file) })),
          });
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }

  const rank = (f) => SEVERITIES.indexOf(f.severity);
  findings.sort((a, b) => rank(b) - rank(a) || a.file.localeCompare(b.file) || a.line - b.line);
  const errors = sources.filter((s) => program.getSyntacticDiagnostics(s).length).map((s) => name(s.fileName));
  return { root, files: files.length, skipped, unparsed: errors, findings, suppressed };
}
