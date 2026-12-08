// The dangerous operations. Each check returns the trace that reaches it, or nothing.
import ts from 'typescript';
import { unwrap } from './bindings.js';
import { RULES } from './rules.js';
import { calleeName } from './taint.js';

const SHELL = /^(child_process|shelljs)\.(exec|execSync)$|^execa\.(command|commandSync|execaCommand)$/;
const SPAWN = /^child_process\.(spawn|spawnSync|execFile|execFileSync|fork)$|^execa(\.execa|\.execaSync)?$/;
const VM = /^vm\.(runInThisContext|runInNewContext|runInContext|compileFunction|Script)$/;
const FILES = /^(fs|fs\/promises|fs\.promises|fs-extra)\.(readFile|writeFile|appendFile|createReadStream|createWriteStream|unlink|rm|rmdir|readdir|open|copyFile|rename|mkdir|outputFile|remove|readJson)(Sync)?$/;
const HTTP = /^(axios|got|needle|request|superagent|node-fetch|undici|http|https)(\.(get|post|put|patch|delete|head|request|fetch|default))?$/;
const SQL_METHODS = /^(query|execute|raw|all|get|run|each|prepare|exec|literal|\$queryRawUnsafe|\$executeRawUnsafe)$/;
const SQL_ALWAYS = /^(query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)$/;
const SQL_OBJECTS = /(^|\.)(db|pool|conn|connection|sequelize|knex|prisma|mysql|pg|database)$/i;
const SQL_WORDS = /\b(select\s[\s\S]*\bfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|where\s|order\s+by)\b/i;
const MONGO_METHODS = /^(find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments)$/;

// What may come before client input in a URL without letting it pick the host.
// CONFIG stands for a value that is not client input, such as process.env.API.
const CONFIG = '\u0001';
const FIXED_HOST = /^(\u0001|[a-z][a-z0-9+.-]*):\/\/[^/?#]+[/?#]/i;
const OWN_PATH = /^([?#]|\/[^/\\])/; // not a lone "/": "/" + "/evil.example" leaves the site
const CONFIGURED_BASE = /^\u0001[^/?#:]*(\/(?!\/)|[?#])/;
const SHELL_PROGRAM = /^(\/(usr\/)?bin\/)?(sh|bash|zsh|dash|cmd(\.exe)?|powershell(\.exe)?|pwsh)$/i;

const option = (object, name) =>
  object && ts.isObjectLiteralExpression(object)
    ? object.properties
        .filter((p) => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && p.name.getText().replace(/['"]/g, '') === name)
        .map((p) => p.initializer ?? p.name)[0]
    : undefined;

export function createSinks({ imported, isGlobal, symbolOf }, taint, usesMongo) {
  /** A string as a list of fixed text and expressions, following a variable once or twice. */
  function parts(node, depth = 0) {
    node = unwrap(node);
    if (ts.isStringLiteralLike(node)) return [{ text: node.text }];
    if (ts.isTemplateExpression(node)) {
      return [{ text: node.head.text }, ...node.templateSpans.flatMap((s) => [...parts(s.expression, depth + 1), { text: s.literal.text }])];
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      return [...parts(node.left, depth), ...parts(node.right, depth)];
    }
    if (ts.isIdentifier(node) && depth < 3) {
      const declaration = symbolOf(node)?.declarations?.[0];
      if (declaration && ts.isVariableDeclaration(declaration) && declaration.initializer) return parts(declaration.initializer, depth + 1);
    }
    return [{ node }];
  }

  /** `{ ... }` written in place or kept in a variable. */
  function objectBehind(node) {
    node = unwrap(node);
    if (ts.isIdentifier(node)) node = unwrap(symbolOf(node)?.declarations?.[0]?.initializer);
    return node && ts.isObjectLiteralExpression(node) ? node : null;
  }

  const literalText = (node) => parts(node).map((p) => p.text ?? ' ? ').join('');

  /** True when client input can decide the host of a URL. */
  function choosesHost(node) {
    let prefix = '';
    for (const part of parts(node)) {
      if (part.text !== undefined) prefix += part.text;
      else if (taint.of(part.node)) return !(FIXED_HOST.test(prefix) || OWN_PATH.test(prefix) || CONFIGURED_BASE.test(prefix));
      else prefix += CONFIG;
    }
    return true;
  }

  /**
   * A check on the same value in the same function lowers the severity: it may be enough
   * or not, and a person has to decide. `x.startsWith(base)` is the strongest one.
   */
  function guarded(found, argument) {
    if (!found) return found;
    const names = new Set();
    const collect = (n) => {
      if (ts.isIdentifier(n)) names.add(n.text);
      ts.forEachChild(n, collect);
    };
    collect(argument);
    let fn = argument.parent;
    while (fn && !ts.isFunctionLike(fn)) fn = fn.parent;
    const checked = (n) => n && ts.isIdentifier(n) && names.has(n.text);
    let severity;
    const look = (n) => {
      if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
        const method = n.expression.name.text;
        const receiver = n.expression.expression;
        const [value] = n.arguments;
        if (method === 'startsWith' && checked(receiver)) severity = 'low';
        else if (method === 'includes' && checked(receiver) && value && ts.isStringLiteralLike(value) && /^(\.\.|\/|\\)/.test(value.text)) severity ??= 'medium';
        else if (method === 'test' && ts.isRegularExpressionLiteral(receiver) && /^\/\^.*\$\//.test(receiver.text) && checked(value)) severity ??= 'medium';
      }
      ts.forEachChild(n, look);
    };
    if (fn?.body) look(fn.body);
    const lower = severity && (severity === 'low' || RULES[found.rule].severity !== 'medium');
    return lower ? { ...found, severity, note: 'the value is checked nearby: verify that the check is enough' } : found;
  }

  const hit = (rule, argument, extra = {}) => {
    const trace = argument && taint.of(argument);
    return trace ? { rule, trace, ...extra } : null;
  };

  function check(node) {
    // MongoDB runs a $where string as JavaScript on the database server.
    if (ts.isPropertyAssignment(node) && node.name.getText().replace(/['"]/g, '') === '$where') {
      return hit('nosql-injection', node.initializer, { severity: 'high' });
    }
    const isNew = ts.isNewExpression(node);
    if (!isNew && !ts.isCallExpression(node)) return null;
    const callee = unwrap(node.expression);
    const args = node.arguments ?? [];
    const [one, two, three] = args;
    if (!one) return null;
    const name = calleeName(node);
    const from = imported(callee) ?? '';
    const receiver = ts.isPropertyAccessExpression(callee) ? callee.expression.getText() : '';

    if (SHELL.test(from)) return hit('command-injection', one);
    if (SPAWN.test(from)) {
      const options = [two, three].find((a) => a && option(a, 'shell'));
      if (options && option(options, 'shell').kind !== ts.SyntaxKind.FalseKeyword) return hit('command-injection', one) ?? hit('command-injection', two);
      const shell = ts.isStringLiteralLike(one) && SHELL_PROGRAM.test(one.text);
      return hit('command-injection', one) ?? (shell ? hit('command-injection', two) : null);
    }
    if (isGlobal(callee) && (name === 'eval' || name === 'Function')) return hit('code-injection', args[args.length - 1]);
    if (VM.test(from)) return hit('code-injection', one);
    if (isGlobal(callee) && /^set(Timeout|Interval)$/.test(name) && (ts.isTemplateExpression(one) || ts.isBinaryExpression(one))) {
      return hit('code-injection', one);
    }
    if (/^(node-serialize|serialize-to-js)\.(unserialize|deserialize)$/.test(from)) return hit('unsafe-deserialization', one);

    if (FILES.test(from)) {
      if (/\.(copyFile|rename)(Sync)?$/.test(from) && !taint.of(one)) return guarded(hit('path-traversal', two), two);
      return guarded(hit('path-traversal', one), one);
    }

    if ((isGlobal(callee) && name === 'fetch') || HTTP.test(from)) {
      let url = one;
      const settings = objectBehind(one);
      if (ts.isStringLiteralLike(one) && /^(get|post|put|patch|delete|head)$/i.test(one.text)) url = two;
      // With an options object only the address matters, not the data that is sent.
      else if (settings) url = option(settings, 'url') ?? option(settings, 'uri') ?? option(settings, 'hostname') ?? option(settings, 'host');
      return url && choosesHost(url) ? hit('ssrf', url) : null;
    }

    if (ts.isPropertyAccessExpression(callee)) {
      if (/^(res|response|reply)\b/.test(receiver) || /\.(response)$/.test(receiver) || receiver === 'ctx') {
        if (name === 'redirect') {
          const target = args.length > 1 && ts.isNumericLiteral(one) ? two : one;
          return choosesHost(target) ? guarded(hit('open-redirect', target), target) : null;
        }
        if (name === 'sendFile' || name === 'download') return option(two, 'root') ? null : guarded(hit('path-traversal', one), one);
        if (name === 'send' || name === 'write' || name === 'end') {
          const direct = /^(req|request)\.(query|params)\.\w+$/.test(unwrap(one).getText());
          const html = !ts.isObjectLiteralExpression(unwrap(one)) && /<[a-z!/]/i.test(literalText(one));
          return direct || html ? hit('xss', one) : null;
        }
      }
      if (SQL_METHODS.test(name)) {
        const sql = option(one, 'sql') ?? option(one, 'text') ?? one;
        const looksSql = SQL_WORDS.test(literalText(sql));
        const dynamicSql = SQL_ALWAYS.test(name) && SQL_OBJECTS.test(receiver) && !ts.isObjectLiteralExpression(unwrap(sql));
        if (looksSql || dynamicSql) return hit('sql-injection', sql);
      }
      if (usesMongo && MONGO_METHODS.test(name) && ts.isExpression(one)) {
        const filter = unwrap(one);
        if (/^(req|request)\.(body|query)$/.test(filter.getText())) return hit('nosql-injection', filter);
        if (ts.isObjectLiteralExpression(filter)) {
          for (const property of filter.properties) {
            const value = ts.isPropertyAssignment(property) ? unwrap(property.initializer) : null;
            if (value && /^(req|request)\.(body|query)\.\w+$/.test(value.getText())) return hit('nosql-injection', value);
          }
        }
      }
    }
    return null;
  }

  return { check };
}
