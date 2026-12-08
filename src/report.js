// Output formats. The scanned code is untrusted: control characters never reach the terminal.
import { RULES, SEVERITIES } from './rules.js';

const clean = (text) => String(text).replace(/[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/g, '?');

export function toText({ findings, files, skipped, unparsed = [], suppressed }) {
  const out = [];
  for (const f of findings) {
    out.push(`${f.severity.toUpperCase()}  ${f.rule} (${f.cwe})  ${clean(f.file)}:${f.line}`);
    out.push(`  ${f.title}`);
    out.push(`  ${clean(f.code)}`);
    for (const [i, s] of f.path.entries()) out.push(`  ${i ? '  ->' : 'from'} ${clean(s.file)}:${s.line}  ${clean(s.text)}`);
    if (f.note) out.push(`  note: ${f.note}`);
    out.push(`  fix:  ${f.fix}`, '');
  }
  const summary = [...SEVERITIES].reverse().map((s) => [s, findings.filter((f) => f.severity === s).length]).filter(([, n]) => n).map(([s, n]) => `${n} ${s}`);
  out.push(`${findings.length ? summary.join(', ') : 'No findings'} in ${files} ${files === 1 ? 'file' : 'files'}.`);
  if (suppressed) out.push(`${suppressed} suppressed by sinktrace-ignore comments.`);
  if (skipped.length) out.push(`Not analyzed (too large): ${clean(skipped.join(', '))}`);
  if (unparsed.length) out.push(`Files with syntax errors, maybe only partly analyzed: ${unparsed.length}.`);
  return `${out.join('\n')}\n`;
}

const fence = (text) => {
  const longest = Math.max(2, ...(text.match(/`+/g) ?? []).map((t) => t.length));
  const ticks = '`'.repeat(longest + 1);
  return `${ticks}\n${text}\n${ticks}`;
};

/** One draft per finding, for a private report to the maintainers. */
export function toMarkdown({ findings }, { commit, policy } = {}) {
  if (!findings.length) return 'No findings.\n';
  const intro = [
    '# Security findings (drafts)',
    '',
    'These are automatic results. Verify each one before reporting it, and send it privately.',
    policy ? `This project publishes a security policy: read \`${policy}\` first.` : 'No SECURITY.md was found: look for a private channel before disclosing anything.',
    '',
  ];
  const drafts = findings.map((f, i) => [
    `## ${i + 1}. ${f.title}`,
    '',
    `Severity: ${f.severity} (automatic estimate) · ${f.cwe} · \`${clean(f.file)}:${f.line}\`${commit ? ` · commit ${commit}` : ''}`,
    '',
    '### Vulnerable code',
    fence(clean(f.code)),
    '',
    '### Data path',
    fence(f.path.map((s) => `${clean(s.file)}:${s.line}  ${clean(s.text)}`).join('\n')),
    '',
    '### How it was confirmed',
    '_To be written by you, after testing on your own local copy. Do not test systems you are not allowed to test._',
    '',
    '### Impact',
    '_What someone could do, in this application._',
    '',
    '### Suggested fix',
    f.fix,
    '',
  ].join('\n'));
  return [...intro, ...drafts].join('\n');
}

const SCORE = { low: '3.0', medium: '5.5', high: '8.0', critical: '9.5' };
const LEVEL = { low: 'note', medium: 'warning', high: 'error', critical: 'error' };

export function toSarif({ findings }, { prefix = '' } = {}) {
  const location = (s, message) => ({
    physicalLocation: {
      artifactLocation: { uri: encodeURI(`${prefix}${s.file}`).replace(/#/g, '%23').replace(/\?/g, '%3F') },
      region: { startLine: s.line, startColumn: s.column },
    },
    ...(message ? { message: { text: message } } : {}),
  });
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'sinktrace',
          informationUri: 'https://github.com/CONECTAMANNY/sinktrace',
          rules: Object.entries(RULES).map(([id, r]) => ({
            id,
            shortDescription: { text: r.title },
            help: { text: r.fix },
            properties: { tags: ['security', r.cwe], 'security-severity': SCORE[r.severity] },
          })),
        },
      },
      results: findings.map((f) => ({
        ruleId: f.rule,
        level: LEVEL[f.severity],
        message: { text: f.note ? `${f.title} (${f.note})` : f.title },
        locations: [location(f)],
        codeFlows: [{ threadFlows: [{ locations: f.path.map((s) => ({ location: location(s, s.text) })) }] }],
      })),
    }],
  };
}
