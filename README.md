# sinktrace

Find paths from **what a visitor sends** to **a dangerous operation** in JavaScript and TypeScript. It follows the value across variables, functions and files, and shows you every step. It reads your code and never runs it.

```bash
npm install -g github:CONECTAMANNY/sinktrace
sinktrace .
```

```text
HIGH  sql-injection (CWE-89)  routes/login.js:12
  Client input is part of an SQL statement
  db.query("SELECT * FROM users WHERE email = '" + email + "'");
  from routes/login.js:10  req.body
    -> routes/login.js:12  db.query("SELECT * FROM users WHERE email = '" + email + "'")
  fix:  Use placeholders and pass the values separately: query("... WHERE id = ?", [id]).
```

## Why

Many security scanners and AI prompts return long lists of *possible* problems. Bug bounty programs and busy maintainers care about one thing: **can someone outside reach it?** sinktrace only reports a dangerous call when data from a request can actually arrive there.

## What it finds

| Rule | CWE | Severity |
| --- | --- | --- |
| `command-injection` | 78 | critical |
| `code-injection` | 94 | critical |
| `unsafe-deserialization` | 502 | critical |
| `sql-injection` | 89 | high |
| `path-traversal` | 22 | high |
| `ssrf` | 918 | high |
| `nosql-injection` | 943 | medium, high for `$where` |
| `xss` (server-built HTML) | 79 | medium |
| `open-redirect` | 601 | medium |

Request data is recognised in Express, Koa, Fastify, Next.js route handlers, AWS Lambda and NestJS decorators.

## Less noise

- A parameterised query, `execFile` with an argument list, `Number(...)`, `path.basename(...)`, an allow list or a URL with a fixed host are not reported.
- Tests, examples, demos, fixtures and vendored or built code are skipped (`--include-tests` to add them).
- When the value is checked nearby (`startsWith`, a `..` check, an anchored regular expression) the finding stays, with a **lower severity** and a note to verify it.
- Silence one line with `// sinktrace-ignore: reason`.

## Measured

On deliberately vulnerable OWASP apps, [checked on every push](.github/workflows/test.yml) at fixed commits:

- **NodeGoat:** the known eval injection, `$where` injection, SSRF and open redirect are found.
- **Juice Shop:** the known SQL injections in login and search, both `$where` injections, file-serving path traversals, the profile-image SSRF and the redirect are found. Two of its other path findings are false alarms: the value is validated by a lookup that the tool does not understand.

These apps contain many more weaknesses of other kinds (authentication, access control, secrets, client-side XSS) that sinktrace does not look for.

## Limits

Read these before trusting an empty result.

- **JavaScript and TypeScript only.**
- It is a pattern and data-flow tool, much smaller than [Semgrep](https://semgrep.dev) or [CodeQL](https://codeql.github.com). Use it to get a short first list, not instead of them.
- It ignores the order of statements and does not understand validation done with `if`, schema libraries or custom helpers (unless their name starts with `sanitize`, `validate`, `escape` or `isValid`).
- A helper with such a name is trusted even if it is wrong.
- It does not follow values through databases, queues, dependency injection or imports through path aliases.
- **No findings does not mean secure.** Each finding is a lead to verify, not a proof.

## Options

```bash
sinktrace src                          # a folder or a file
sinktrace . --format markdown -o report.md   # report drafts for private disclosure
sinktrace . --format sarif -o out.sarif      # GitHub code scanning
sinktrace . --format json
sinktrace . --fail-on medium           # exit 1 from this severity (default: high)
sinktrace . --exclude data/static      # skip a folder
```

Exit codes: `0` nothing at that level, `1` findings, `2` the scan could not run.

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v6
  - uses: CONECTAMANNY/sinktrace@v1
    with:
      fail-on: high
  - uses: github/codeql-action/upload-sarif@v4
    if: always()
    with:
      sarif_file: sinktrace.sarif
```

Code scanning is free for public repositories; private ones need it enabled.

## Use it from an AI assistant

For assistants that support skills, copy [`SKILL.md`](SKILL.md) into their skills folder and ask: *"check this repository for reachable vulnerabilities"*. The program finds the paths and the assistant reads each one to discard false alarms and propose the fix.

## Responsible use

Analyze code you own or are allowed to review. sinktrace does not attack anything and does not write exploits. If you find a problem in someone else's project, report it privately, following their security policy.

## Credits

The idea of focusing on remotely reachable, reportable problems comes from the [`security-bounty-hunter`](https://github.com/affaan-m/ecc/tree/main/skills/security-bounty-hunter) skill by affaan-m, a set of instructions for an AI assistant. This is an independent program with its own code. The skill covers any language and the whole bounty workflow; sinktrace turns one part of it, finding reachable paths in JavaScript and TypeScript, into something repeatable.

## License

MIT
