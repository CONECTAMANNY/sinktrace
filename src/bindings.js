// What a name refers to: an imported module, or a function of the project.
import ts from 'typescript';

const bare = (name) => name.replace(/^node:/, '');

export function unwrap(node) {
  while (
    node &&
    (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node) ||
      ts.isAwaitExpression(node) || ts.isTypeAssertionExpression(node) || ts.isSatisfiesExpression?.(node))
  ) node = node.expression;
  return node;
}

const requireName = (node) =>
  node && ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'require' &&
  node.arguments.length === 1 && ts.isStringLiteralLike(node.arguments[0])
    ? bare(node.arguments[0].text)
    : null;

export function createBindings(checker) {
  const symbolOf = (node) => {
    if (!node) return undefined;
    if (ts.isIdentifier(node) && ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node) {
      return checker.getShorthandAssignmentValueSymbol(node.parent);
    }
    return checker.getSymbolAtLocation(node);
  };

  const dealias = (symbol) => {
    if (symbol && symbol.flags & ts.SymbolFlags.Alias) {
      const target = checker.getAliasedSymbol(symbol);
      if (target.declarations?.length) return target;
    }
    return symbol;
  };

  /** "child_process.exec", "axios", "fs/promises.readFile"... or null when not imported. */
  function imported(node, depth = 0) {
    node = unwrap(node);
    if (!node || depth > 6) return null;
    const direct = requireName(node);
    if (direct) return direct;
    if (ts.isPropertyAccessExpression(node)) {
      const base = imported(node.expression, depth + 1);
      return base ? `${base}.${node.name.text}` : null;
    }
    if (ts.isCallExpression(node)) {
      // util.promisify(exec) behaves like exec.
      const name = ts.isPropertyAccessExpression(node.expression) ? node.expression.name.text : node.expression.text;
      return name === 'promisify' && node.arguments[0] ? imported(node.arguments[0], depth + 1) : null;
    }
    if (!ts.isIdentifier(node)) return null;
    const declaration = symbolOf(node)?.declarations?.[0];
    if (!declaration) return null;
    if (ts.isImportSpecifier(declaration)) {
      const from = bare(declaration.parent.parent.parent.moduleSpecifier.text);
      return `${from}.${(declaration.propertyName || declaration.name).text}`;
    }
    if (ts.isImportClause(declaration)) return bare(declaration.parent.moduleSpecifier.text);
    if (ts.isNamespaceImport(declaration)) return bare(declaration.parent.parent.moduleSpecifier.text);
    if (ts.isImportEqualsDeclaration(declaration) && ts.isExternalModuleReference(declaration.moduleReference)) {
      return bare(declaration.moduleReference.expression.text);
    }
    if (ts.isVariableDeclaration(declaration) && declaration.initializer) return imported(declaration.initializer, depth + 1);
    if (ts.isBindingElement(declaration) && ts.isObjectBindingPattern(declaration.parent)) {
      const holder = declaration.parent.parent;
      const base = ts.isVariableDeclaration(holder) && holder.initializer ? imported(holder.initializer, depth + 1) : null;
      return base ? `${base}.${(declaration.propertyName || declaration.name).getText()}` : null;
    }
    return null;
  }

  /** The function of the project that a callee names, if it can be told. */
  function functionOf(node, depth = 0) {
    node = unwrap(node);
    if (!node || depth > 6) return null;
    if (ts.isFunctionLike(node)) return node.body ? node : null;
    const name = ts.isPropertyAccessExpression(node) ? node.name : node;
    if (!ts.isIdentifier(name)) return null;
    const symbol = dealias(symbolOf(name));
    for (const declaration of symbol?.declarations ?? []) {
      if (ts.isFunctionLike(declaration) && declaration.body) return declaration;
      let value = declaration.initializer;
      if (ts.isBinaryExpression(declaration)) value = declaration.right;
      else if (ts.isBinaryExpression(declaration.parent) && declaration.parent.left === declaration) value = declaration.parent.right;
      else if (ts.isShorthandPropertyAssignment(declaration)) value = declaration.name;
      else if (ts.isExportAssignment(declaration)) value = declaration.expression;
      const found = value && value !== node ? functionOf(value, depth + 1) : null;
      if (found) return found;
    }
    return null;
  }

  /** True when the name is not declared by the project (eval, fetch, setTimeout...). */
  const isGlobal = (node) => ts.isIdentifier(node) && !symbolOf(node)?.declarations?.length;

  return { symbolOf, dealias, imported, functionOf, isGlobal };
}
