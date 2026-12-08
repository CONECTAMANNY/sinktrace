// Facts about the scanned project, read from its files. No program of it is run,
// not even git: a repository's git settings can execute commands.
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

function climb(start, find) {
  for (let dir = start; ; dir = dirname(dir)) {
    const found = find(dir);
    if (found || dirname(dir) === dir) return found;
  }
}

export function commitOf(root) {
  return climb(root, (dir) => {
    try {
      const git = join(dir, '.git');
      const head = readFileSync(join(git, 'HEAD'), 'utf8').trim();
      if (!head.startsWith('ref: ')) return head.slice(0, 40);
      const ref = head.slice(5);
      if (ref.includes('..')) return undefined;
      if (existsSync(join(git, ref))) return readFileSync(join(git, ref), 'utf8').trim().slice(0, 40);
      return readFileSync(join(git, 'packed-refs'), 'utf8').split('\n').find((l) => l.endsWith(` ${ref}`))?.slice(0, 40);
    } catch {
      return undefined;
    }
  });
}

export function policyOf(root) {
  return ['SECURITY.md', '.github/SECURITY.md', 'docs/SECURITY.md'].find((file) => existsSync(join(root, file)));
}
