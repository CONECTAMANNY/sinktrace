export const RULES = {
  'command-injection': {
    severity: 'critical', cwe: 'CWE-78', title: 'Client input reaches a shell command',
    fix: 'Use execFile or spawn with a fixed program and an argument list, without a shell, and allow only expected values.',
  },
  'code-injection': {
    severity: 'critical', cwe: 'CWE-94', title: 'Client input is executed as code',
    fix: 'Never evaluate client input. Parse it with JSON.parse or Number, or map it to a fixed set of actions.',
  },
  'unsafe-deserialization': {
    severity: 'critical', cwe: 'CWE-502', title: 'Client input is deserialized into objects that can run code',
    fix: 'Use JSON.parse and validate the shape of the result.',
  },
  'sql-injection': {
    severity: 'high', cwe: 'CWE-89', title: 'Client input is part of an SQL statement',
    fix: 'Use placeholders and pass the values separately: query("... WHERE id = ?", [id]).',
  },
  'path-traversal': {
    severity: 'high', cwe: 'CWE-22', title: 'Client input chooses a file path',
    fix: 'Keep only path.basename of the input, or resolve it and check that it stays inside the allowed folder.',
  },
  ssrf: {
    severity: 'high', cwe: 'CWE-918', title: 'Client input chooses where the server sends a request',
    fix: 'Keep the scheme and host fixed in the code, or check the final URL against an allow list.',
  },
  'nosql-injection': {
    severity: 'medium', cwe: 'CWE-943', title: 'Client input is used as a database filter',
    fix: 'Cast each value to the expected type (String(value)) so that it cannot be a query operator.',
  },
  xss: {
    severity: 'medium', cwe: 'CWE-79', title: 'Client input is returned as HTML',
    fix: 'Escape the value, or render it with a template engine that escapes by default.',
  },
  'open-redirect': {
    severity: 'medium', cwe: 'CWE-601', title: 'Client input chooses the redirect target',
    fix: 'Redirect only to paths of your own site, or to an allow list.',
  },
};

export const SEVERITIES = ['low', 'medium', 'high', 'critical'];
