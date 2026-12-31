#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'both sides of a pair add their mask: nothing cancels',
    file: 'src/agg/prg.ts',
    anchor: 'export const pairSign = (u: number, v: number): 1 | -1 => (u > v ? 1 : -1);',
    replace: 'export const pairSign = (u: number, v: number): 1 | -1 => (u > v ? 1 : u < v ? 1 : -1);',
    owner: UNIT('the PRG is SHA-256(seed'),
  },
  {
    id: 'M02', what: 'the PRG never advances its counter: every block repeats',
    file: 'src/agg/prg.ts',
    anchor: '    new DataView(block.buffer).setUint32(32, j);',
    replace: '    new DataView(block.buffer).setUint32(32, j * 0);',
    owner: UNIT('the PRG is SHA-256(seed'),
  },
  {
    id: 'M03', what: 'a user skips its mask with user 0 (shown on the page)',
    file: 'src/agg/protocol.ts',
    anchor: '    for (const v of cohort) if (v !== u) y = addVec(',
    replace: '    for (const v of cohort) if (v !== u && v !== 0) y = addVec(',
    owner: CLAIM('masks that cancel: every mask re-expanded'),
  },
  {
    id: 'M04', what: 'Lagrange interpolation with the wrong sign: shares rebuild the wrong secret',
    file: 'src/agg/shamir.ts',
    anchor: '      num = m(num * -xj);',
    replace: '      num = m(num * xj);',
    owner: UNIT('Shamir: any t shares reconstruct'),
  },
  {
    id: 'M05', what: 'the round goes ahead with fewer survivors than the threshold',
    file: 'src/agg/protocol.ts',
    anchor: '  if (survivors.length < c.opts.t) return fail();',
    replace: '  if (survivors.length < 2) return fail();',
    prelude: { anchor: "  add('survivors', survivors.length >= c.opts.t,", replace: "  add('survivors', survivors.length >= 2," },
    owner: UNIT('a dropout: the naive sum is garbage'),
  },
  {
    id: 'M06', what: 'an honest user reveals both kinds of share for one user (double masking broken)',
    file: 'src/agg/protocol.ts',
    anchor: '      if (before && before !== kind) {',
    replace: '      if (before && before !== kind && holder < 0) {',
    owner: CLAIM('the late message: the rebuilt key is the advertised one'),
  },
  {
    id: 'M07', what: 'no self mask is added even with double masking on',
    file: 'src/agg/protocol.ts',
    anchor: '    if (this.opts.selfMask) y = addVec(',
    replace: '    if (this.opts.selfMask && u < 0) y = addVec(',
    owner: UNIT('a late message: with pairwise masks only'),
  },
  {
    id: 'M08', what: 'the server removes a dropped user’s masks with the wrong sign (shown on the page)',
    file: 'src/agg/protocol.ts',
    anchor: '    for (const w of survivors) sum = subVec(sum, signedMask(w, u, ',
    replace: '    for (const w of survivors) sum = subVec(sum, signedMask(u, w, ',
    owner: CLAIM('dropout recovery: the survivors’ exact totals'),
  },
  {
    id: 'M09', what: 'pairwise seeds use only part of the ECDH secret',
    file: 'src/agg/protocol.ts',
    anchor: 'export const seedOf = (shared: string): string => toHex(sha256Bytes(fromHex(shared)));',
    replace: 'export const seedOf = (shared: string): string => toHex(sha256Bytes(fromHex(shared).subarray(0, 16)));',
    owner: CLAIM('the late message: the rebuilt key is the advertised one'),
  },
  {
    id: 'M10', what: 'colluders hand over only masking-key shares (the split grid shown on the page)',
    file: 'src/agg/scenarios.ts',
    anchor: '  const bShares = colluders.map((v) => c.users[v].held.get(SPLIT_TARGET)!.b);',
    replace: '  const bShares = colluders.slice(1).map((v) => c.users[v].held.get(SPLIT_TARGET)!.b);',
    owner: CLAIM('splitting the survivors: every cell of the real-run grid'),
  },
  {
    id: 'M11', what: 'the second round includes the target: the difference is zero',
    file: 'src/agg/scenarios.ts',
    anchor: '  const second = await round(everyone.filter((u) => u !== target), random);',
    replace: '  const second = await round(everyone.filter((u) => u !== target || u === 0), random);',
    owner: CLAIM('the negative claim: two honest rounds pass every check'),
  },
  {
    id: 'M13', what: 'the masks table shows totals off by one (display)',
    file: 'src/ui/masksPanel.ts',
    anchor: "'data-field': 'sum-inputs' }, vecDec(r.sumInputs))",
    replace: "'data-field': 'sum-inputs' }, vecDec(r.sumInputs.map((x) => x + 1)))",
    owner: CLAIM('masks that cancel: every mask re-expanded'),
  },
  {
    id: 'M14', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/roundsPanel.ts',
    anchor: "      all && r.exposed ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What secure aggregation does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',\n",
    replace: '',
    owner: CLAIM('the negative claim: two honest rounds pass every check'),
  },
  {
    id: 'M15', what: 'a check inside the fixture not enforced: double masking (§4.1d bite, assertion 2)',
    file: 'src/agg/scenarios.ts',
    anchor: "    { key: 'double-masking', ok: c.opts.selfMask, enforced: true,",
    replace: "    { key: 'double-masking', ok: c.opts.selfMask, enforced: false,",
    owner: CLAIM('the negative claim: two honest rounds pass every check'),
  },
  {
    id: 'M12', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
