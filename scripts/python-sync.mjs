#!/usr/bin/env node
/*
 * The Python starter and solutions are written ONCE, as PYTHON_STARTER,
 * PYTHON_WORKED and PYTHON_CONTROL in src/student-challenge.ts (what the page
 * shows). This writes them to python/starters/server.py and
 * python/solutions/{worked,control}.py (`write`) or fails when they differ
 * (`check`), so the kit can never drift from the page.
 */
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname } from 'node:path';

const source = readFileSync('src/student-challenge.ts', 'utf8');
const constant = (name) => {
  const m = new RegExp(`export const ${name} = \`([\\s\\S]*?)\`;`).exec(source);
  if (!m) throw new Error(`${name} not found in src/student-challenge.ts`);
  if (/\$\{|\\/.test(m[1])) throw new Error(`${name} must be a plain template literal (no \${} or escapes)`);
  return m[1];
};
const targets = { 'python/starters/server.py': 'PYTHON_STARTER', 'python/solutions/worked.py': 'PYTHON_WORKED', 'python/solutions/control.py': 'PYTHON_CONTROL' };
const mode = process.argv[2] ?? 'check';
let stale = 0;
for (const [file, name] of Object.entries(targets)) {
  const text = constant(name);
  if (mode === 'write') {
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, text);
  } else if (!existsSync(file) || readFileSync(file, 'utf8') !== text) {
    console.error(`stale: ${file} differs from ${name}`);
    stale++;
  }
}
if (stale) process.exit(1);
console.log(`python ${mode}: ${Object.keys(targets).length} files ${mode === 'write' ? 'written' : 'match'}`);
