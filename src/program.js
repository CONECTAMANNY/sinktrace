// Parse the files with the TypeScript compiler. Only relative imports between the
// listed files are resolved: nothing from node_modules is read and nothing is run.
import { posix } from 'node:path';
import ts from 'typescript';

const EXTENSIONS = ['', '.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs', '/index.ts', '/index.tsx', '/index.js', '/index.jsx'];
const toPosix = (path) => path.split('\\').join('/');

export function createProgram(files) {
  const names = files.map(toPosix);
  const known = new Set(names);
  const options = {
    allowJs: true,
    noEmit: true,
    noLib: true,
    noResolve: true, // never add files that were not listed
    types: [],
    target: ts.ScriptTarget.ESNext,
    module: ts.ModuleKind.ESNext,
    jsx: ts.JsxEmit.Preserve,
  };
  const host = ts.createCompilerHost(options);
  host.resolveModuleNameLiterals = (literals, containingFile) =>
    literals.map(({ text }) => {
      if (!text.startsWith('.')) return { resolvedModule: undefined };
      const base = posix.join(posix.dirname(toPosix(containingFile)), text);
      // TypeScript sources import "./x.js" for the file "x.ts".
      const bases = [base, base.replace(/\.[cm]?jsx?$/, '')];
      for (const candidate of bases.flatMap((b) => EXTENSIONS.map((e) => b + e))) {
        if (known.has(candidate)) {
          const extension = ts.Extension[Object.keys(ts.Extension).find((k) => candidate.endsWith(ts.Extension[k]))];
          return { resolvedModule: { resolvedFileName: candidate, extension, isExternalLibraryImport: false } };
        }
      }
      return { resolvedModule: undefined };
    });
  const program = ts.createProgram(names, options, host);
  return { program, checker: program.getTypeChecker(), sources: names.map((n) => program.getSourceFile(n)).filter(Boolean) };
}
