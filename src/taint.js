// Follow values sent by a client through variables, calls and returns, across files.
// It ignores the order of statements and does not understand validation by `if`.
import ts from 'typescript';
import { unwrap } from './bindings.js';

const REQUEST_PARTS = {
  req: ['query', 'body', 'params', 'headers', 'cookies', 'url', 'originalUrl', 'path', 'files', 'file', 'rawBody', 'hostname', 'nextUrl'],
  ctx: ['query', 'params', 'headers', 'cookies', 'request.body', 'request.query', 'request.headers', 'request.files'],
  event: ['body', 'queryStringParameters', 'multiValueQueryStringParameters', 'pathParameters', 'rawQueryString', 'rawPath'],
};
REQUEST_PARTS.request = REQUEST_PARTS.req;
const REQUEST_METHODS = new Set(['get', 'header', 'param', 'json', 'text', 'formData']);
const DECORATORS = new Set(['Body', 'Query', 'Param', 'Headers']);

// Calls whose result can no longer carry an attack.
const SANITIZERS = /^(Number|parseInt|parseFloat|Boolean|BigInt|basename|encodeURIComponent|isNaN|escape\w*|sanitize\w*|validate\w*|isValid\w*|toInt|toNumber)$/i;
// Calls whose result carries whatever their arguments carry.
const PROPAGATORS = /^(String|decodeURI|decodeURIComponent|unescape|parse|stringify|join|resolve|normalize|from|format|assign|values|keys|entries|concat|URL|URLSearchParams|toString|merge|trim)$/;
const BOOLEAN_METHODS = new Set(['includes', 'indexOf', 'lastIndexOf', 'startsWith', 'endsWith', 'some', 'every', 'has', 'test', 'localeCompare', 'charCodeAt']);
const CALLBACK_METHODS = new Set(['forEach', 'map', 'filter', 'find', 'some', 'every', 'flatMap', 'reduce', 'then']);
const STRING_OPERATORS = new Set([
  ts.SyntaxKind.PlusToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.EqualsToken, ts.SyntaxKind.PlusEqualsToken, ts.SyntaxKind.CommaToken,
]);
const ASSIGNMENTS = new Set([
  ts.SyntaxKind.EqualsToken, ts.SyntaxKind.PlusEqualsToken, ts.SyntaxKind.BarBarEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken,
]);

export const calleeName = (node) => {
  const callee = unwrap(node.expression);
  if (ts.isIdentifier(callee)) return callee.text;
  return ts.isPropertyAccessExpression(callee) ? callee.name.text : '';
};

export function step(node, what) {
  const file = node.getSourceFile();
  const { line, character } = file.getLineAndCharacterOfPosition(node.getStart());
  const text = (what ?? node.getText()).replace(/\s+/g, ' ');
  return { file: file.fileName, line: line + 1, column: character + 1, text: text.length > 90 ? `${text.slice(0, 87)}...` : text };
}

export function createTaint({ symbolOf, dealias, functionOf }, sources) {
  const marked = new Map(); // symbol -> trace
  const returns = new Map(); // function node -> trace
  let changed = false;

  // A trace is the list of places a value went through, source first.
  const extend = (trace, node) => {
    const next = step(node);
    const last = trace[trace.length - 1];
    return trace.length >= 12 || (last.file === next.file && last.line === next.line) ? trace : [...trace, next];
  };

  function requestRoot(node) {
    if (!ts.isIdentifier(node) || !REQUEST_PARTS[node.text]) return null;
    return symbolOf(node)?.declarations?.some(ts.isParameter) ? node.text : null;
  }

  /** `req.query.id`, `ctx.request.body`, `request.json()`... */
  function isSource(node) {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      return ts.isPropertyAccessExpression(callee) && REQUEST_METHODS.has(callee.name.text) &&
        ['req', 'request'].includes(requestRoot(callee.expression));
    }
    if (!ts.isPropertyAccessExpression(node)) return false;
    const root = requestRoot(node.expression);
    if (root) return REQUEST_PARTS[root].includes(node.name.text);
    const inner = node.expression;
    return ts.isPropertyAccessExpression(inner) && requestRoot(inner.expression) === 'ctx' &&
      REQUEST_PARTS.ctx.includes(`${inner.name.text}.${node.name.text}`);
  }

  function of(node) {
    node = unwrap(node);
    if (!node) return null;
    if (isSource(node)) return [step(node)];
    // Name the exact field in the report: req.query.id rather than req.query.
    if ((ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) && isSource(node.expression)) {
      return node.name?.text === 'length' ? null : [step(node)];
    }
    if (ts.isIdentifier(node)) return marked.get(dealias(symbolOf(node))) ?? null;
    if (ts.isPropertyAccessExpression(node)) {
      if (node.name.text === 'length' || node.name.text === 'size') return null;
      return of(node.expression) ?? marked.get(symbolOf(node.name)) ?? null;
    }
    // A tainted key into a trusted object gives a trusted value (an allow list).
    if (ts.isElementAccessExpression(node)) return of(node.expression);
    if (ts.isTemplateExpression(node)) return first(node.templateSpans.map((s) => s.expression));
    if (ts.isBinaryExpression(node)) {
      return STRING_OPERATORS.has(node.operatorToken.kind) ? (of(node.right) ?? of(node.left)) : null;
    }
    if (ts.isConditionalExpression(node)) return allowListed(node) ? of(node.whenFalse) : (of(node.whenTrue) ?? of(node.whenFalse));
    if (ts.isSpreadElement(node) || ts.isSpreadAssignment(node)) return of(node.expression);
    if (ts.isArrayLiteralExpression(node)) return first(node.elements);
    if (ts.isObjectLiteralExpression(node)) {
      return first(node.properties.map((p) => (ts.isPropertyAssignment(p) ? p.initializer : ts.isShorthandPropertyAssignment(p) ? p.name : p.expression)));
    }
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) return ofCall(node);
    return null;
  }

  /** `ALLOWED.includes(x) ? x : fallback` can only give an allowed value. */
  function allowListed({ condition, whenTrue }) {
    const test = unwrap(condition);
    return ts.isCallExpression(test) && ts.isPropertyAccessExpression(test.expression) &&
      ['includes', 'has'].includes(test.expression.name.text) && !of(test.expression.expression) &&
      test.arguments[0]?.getText() === whenTrue.getText();
  }

  function first(nodes) {
    for (const node of nodes) {
      const trace = node && of(node);
      if (trace) return trace;
    }
    return null;
  }

  function ofCall(node) {
    const name = calleeName(node);
    if (SANITIZERS.test(name)) return null;
    const fn = functionOf(node.expression);
    if (fn) return returns.get(fn) ?? null;
    const args = node.arguments ?? [];
    const callee = unwrap(node.expression);
    if (ts.isPropertyAccessExpression(callee) && !BOOLEAN_METHODS.has(name)) {
      const receiver = of(callee.expression);
      if (receiver) return receiver;
    }
    return PROPAGATORS.test(name) ? first(args) : null;
  }

  function mark(symbol, trace, at) {
    if (!symbol || marked.has(symbol)) return;
    marked.set(symbol, extend(trace, at));
    changed = true;
  }

  /** Taint every name bound by `x`, `{ a, b }` or `[a, b]`. */
  function bind(name, trace, at) {
    if (ts.isIdentifier(name)) mark(symbolOf(name), trace, at);
    else for (const element of name.elements) if (!ts.isOmittedExpression(element)) bind(element.name, trace, at);
  }

  const keyOf = (element) => (element.propertyName || element.name).getText();

  /** `const { body } = req` and handlers written as `({ query }, res) => ...`. */
  function bindRequestPattern(pattern, root) {
    if (!ts.isObjectBindingPattern(pattern)) return;
    for (const element of pattern.elements) {
      if (REQUEST_PARTS[root].includes(keyOf(element))) bind(element.name, [step(element, `${root}.${keyOf(element)}`)], element);
    }
  }

  function bindHandlerParameters(fn) {
    const [one, two] = fn.parameters;
    if (one && !ts.isIdentifier(one.name) && two && /^(res|response|reply|next)$/.test(two.name.getText())) {
      bindRequestPattern(one.name, 'req');
    }
    for (const parameter of fn.parameters) {
      const decorator = (ts.getDecorators?.(parameter) ?? []).find((d) => DECORATORS.has(d.expression.expression?.text));
      if (decorator) bind(parameter.name, [step(parameter, `${decorator.getText()} ${parameter.name.getText()}`)], parameter);
    }
  }

  function passArguments(call) {
    const fn = functionOf(call.expression);
    if (fn) {
      call.arguments.forEach((argument, i) => {
        const trace = of(argument);
        const parameter = fn.parameters[i] ?? fn.parameters.find((p) => p.dotDotDotToken);
        if (trace && parameter) bind(parameter.name, trace, parameter);
      });
    }
    const callee = unwrap(call.expression);
    if (!ts.isPropertyAccessExpression(callee)) return;
    const name = callee.name.text;
    if (CALLBACK_METHODS.has(name)) {
      const receiver = of(callee.expression);
      const callback = receiver && functionOf(call.arguments[0]);
      const parameter = callback?.parameters[name === 'reduce' ? 1 : 0];
      if (parameter) bind(parameter.name, receiver, parameter);
    } else if (name === 'push' || name === 'unshift') {
      const trace = first(call.arguments);
      const target = unwrap(callee.expression);
      if (trace && ts.isIdentifier(target)) mark(symbolOf(target), trace, call);
    }
  }

  function visit(node) {
    if (ts.isFunctionLike(node) && node.body) {
      bindHandlerParameters(node);
      if (!ts.isBlock(node.body)) addReturn(node, node.body);
    } else if (ts.isVariableDeclaration(node) && node.initializer) {
      const init = unwrap(node.initializer);
      const root = requestRoot(init);
      if (root) bindRequestPattern(node.name, root);
      const trace = of(init);
      if (trace) bind(node.name, trace, node);
    } else if (ts.isBinaryExpression(node) && ASSIGNMENTS.has(node.operatorToken.kind)) {
      const trace = of(node.right);
      let target = unwrap(node.left);
      while (trace && ts.isElementAccessExpression(target)) target = unwrap(target.expression);
      if (trace) mark(symbolOf(ts.isPropertyAccessExpression(target) ? target.name : target), trace, node);
    } else if (ts.isForOfStatement(node) && ts.isVariableDeclarationList(node.initializer)) {
      const trace = of(node.expression);
      if (trace) bind(node.initializer.declarations[0].name, trace, node.initializer);
    } else if (ts.isReturnStatement(node) && node.expression) {
      let fn = node.parent;
      while (fn && !ts.isFunctionLike(fn)) fn = fn.parent;
      if (fn) addReturn(fn, node.expression);
    } else if (ts.isCallExpression(node)) {
      passArguments(node);
    }
    ts.forEachChild(node, visit);
  }

  function addReturn(fn, expression) {
    if (returns.has(fn)) return;
    const trace = of(expression);
    if (trace) {
      returns.set(fn, extend(trace, expression));
      changed = true;
    }
  }

  // Repeat until nothing new is learned.
  for (let round = 0; round < 15; round++) {
    changed = false;
    for (const source of sources) visit(source);
    if (!changed) break;
  }
  return { of, extend };
}
