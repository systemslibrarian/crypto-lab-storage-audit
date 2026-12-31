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
    id: 'M01', what: 'the tag omits f_k(i): σ_i = α·m_i (brief E1)',
    file: 'src/por/tag.ts',
    anchor: 'export const sigmaOf = (alpha: bigint, m: bigint, f: bigint): bigint => add(mul(alpha, m), f);',
    replace: 'export const sigmaOf = (alpha: bigint, m: bigint, f: bigint): bigint => add(mul(alpha, m), f * 0n);',
    owner: UNIT('KAT A: m_0 = 0x3da2892d37823d9298e1d5011d7dcf'),
  },
  {
    id: 'M02', what: 'the verifier sums f_k(i) without the weights ν_i (brief E2)',
    file: 'src/por/audit.ts',
    anchor: '    for (const { i, nu } of q) prfSum = add(prfSum, mul(nu, await this.f(i)));',
    replace: '    for (const { i } of q) prfSum = add(prfSum, await this.f(i));',
    owner: UNIT('KAT B: challenge {(1,3),(4,7),(6,11)}'),
  },
  {
    id: 'M03', what: 'σ computed modulo a different prime, 2^127 − 3 (brief E3)',
    file: 'src/por/tag.ts',
    anchor: 'export const sigmaOf = (alpha: bigint, m: bigint, f: bigint): bigint => add(mul(alpha, m), f);',
    replace: 'export const sigmaOf = (alpha: bigint, m: bigint, f: bigint): bigint => add(0n, (alpha * m + f) % ((1n << 127n) - 3n)) + mul(alpha, 0n);',
    owner: UNIT('KAT A: m_0 = 0x3da2892d37823d9298e1d5011d7dcf'),
  },
  {
    id: 'M04', what: 'challenges drawn from a fixed seed the server can know (brief E4)',
    file: 'src/por/audit.ts',
    anchor: 'export function sampleChallenge(n: number, c: number, random: RandomBytes = webRandom): Challenge {',
    replace: 'export function sampleChallenge(n: number, c: number, random: RandomBytes = (k) => new Uint8Array(k).fill(7)): Challenge {',
    owner: UNIT('the default challenge source is crypto.getRandomValues'),
  },
  {
    id: 'M05', what: '“pass” without the equality check (brief E5)',
    file: 'src/por/audit.ts',
    anchor: '    const equal = sigma === rhs;',
    replace: '    const equal = true || sigma === rhs;',
    owner: UNIT('check C: altering a challenged block by +1 fails verification'),
  },
  {
    id: 'M06', what: 'Lagrange interpolation with the wrong sign: wrong parity, wrong rebuild',
    file: 'src/por/rs.ts',
    anchor: '      num = mul(num, sub(x, xs[m]));',
    replace: '      num = mul(num, sub(xs[m], x));',
    owner: UNIT('hand KAT: data (5, 7) is the line'),
  },
  {
    id: 'M07', what: 'the “exact” detection probability computed with replacement',
    file: 'src/stats/trials.ts',
    anchor: '  for (let j = 0; j < c; j++) miss *= (n - d - j) / (n - j);',
    replace: '  for (let j = 0; j < c; j++) miss *= (n - d) / n;',
    owner: UNIT('D: n = 1,000, d = 10, c = 300'),
  },
  {
    id: 'M08', what: 'the dropping server still answers for the blocks it dropped',
    file: 'src/server/sim.ts',
    anchor: "    this.tags = file.tags.map((s, i) => (behaviour.kind === 'drop' && behaviour.blocks.has(i) ? null : s));",
    replace: '    this.tags = file.tags.map((s) => s);',
    prelude: { anchor: "(behaviour.kind === 'drop' && behaviour.blocks.has(i) ? null : behaviour.kind === 'alter'", replace: "(behaviour.kind === 'alter'" },
    owner: CLAIM('a cheating server: in the run every miss passed and every hit was rejected'),
  },
  {
    id: 'M09', what: 'the rebuild goes ahead with k − 1 blocks',
    file: 'src/por/rs.ts',
    anchor: '  if (idx.length < k) return { ok: false, have: idx.length, need: k };',
    replace: '  if (idx.length < k - 1) return { ok: false, have: idx.length, need: k };',
    owner: CLAIM('reconstruction: half the blocks rebuild the file byte for byte'),
  },
  {
    id: 'M10', what: 'the client keeps a block whose tag fails instead of discarding it',
    file: 'src/ui/rebuildPanel.ts',
    anchor: '      if (tagOk) fetched.set(i, m);',
    replace: '      fetched.set(i, m);',
    owner: CLAIM('reconstruction: half the blocks rebuild the file byte for byte'),
  },
  {
    id: 'M11', what: 'a response value equal to p parses as an element of Z_p',
    file: 'src/por/field.ts',
    anchor: '  return x < P ? x : null;',
    replace: '  return x <= P ? x : null;',
    owner: UNIT('FAIL-CLOSED: μ or σ outside Z_p is rejected as malformed'),
  },
  {
    id: 'M12', what: 'a challenge of size 0 is accepted',
    file: 'src/por/audit.ts',
    anchor: '  if (!Number.isInteger(c) || c < 1) throw new ChallengeError(SIZE_MESSAGE);',
    replace: '  if (!Number.isInteger(c) || c < 0) throw new ChallengeError(SIZE_MESSAGE);',
    owner: UNIT('FAIL-CLOSED: challenge size 0 is refused'),
  },
  {
    id: 'M13', what: 'an index one past the end passes the pre-send check',
    file: 'src/por/audit.ts',
    anchor: '  if (q.some(({ i }) => !Number.isInteger(i) || i < 0 || i >= n)) return RANGE_MESSAGE;',
    replace: '  if (q.some(({ i }) => !Number.isInteger(i) || i < 0 || i > n)) return RANGE_MESSAGE;',
    owner: UNIT('FAIL-CLOSED: an index out of range is refused before anything is sent'),
  },
  {
    id: 'M14', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/cheatPanel.ts',
    anchor: "      missed ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What one passed audit does NOT show'), h('p', {}, NEGATIVE_CLAIM)) : '',\n",
    replace: '',
    owner: CLAIM('the negative claim: one dropped block in 1,000 passes a ten-block audit'),
  },
  {
    id: 'M15', what: 'a check inside the fixture not enforced: the equation (§4.1d bite, assertion 2)',
    file: 'src/por/audit.ts',
    anchor: "    rows.push({ key: 'equation', ok: equal, enforced: true,",
    replace: "    rows.push({ key: 'equation', ok: equal, enforced: false,",
    owner: CLAIM('the negative claim: one dropped block in 1,000 passes a ten-block audit'),
  },
  {
    id: 'M16', what: 'the measured rejection rate shown over N + 1 audits (display)',
    file: 'src/ui/cheatPanel.ts',
    anchor: "h('strong', { 'data-field': 'rate' }, f5(detected / done))",
    replace: "h('strong', { 'data-field': 'rate' }, f5(detected / (done + 1)))",
    owner: CLAIM('a cheating server: in the run every miss passed and every hit was rejected'),
  },
  {
    id: 'M17', what: 'the per-block reply counted without its MACs (display)',
    file: 'src/ui/hashPanel.ts',
    anchor: '      const macBytes = returned.length * (BLOCK_BYTES + MAC_BYTES);',
    replace: '      const macBytes = returned.length * BLOCK_BYTES + MAC_BYTES;',
    owner: CLAIM('why not just hash: the reply sizes follow'),
  },
  {
    id: 'M18', what: 'parity evaluated one point too far: the code no longer passes through the data',
    file: 'src/por/rs.ts',
    anchor: '  return Array.from({ length: n }, (_, i) => (i < k ? ys[i] : lagrangeAt(xs, ys, pointOf(i))));',
    replace: '  return Array.from({ length: n }, (_, i) => (i < k ? ys[i] : lagrangeAt(xs, ys, pointOf(i + 1))));',
    owner: CLAIM('encode and tag: every data block, parity block and tag re-derived'),
  },
  {
    id: 'M19', what: 'the PRF input written little-endian',
    file: 'src/por/prf.ts',
    anchor: '  new DataView(b.buffer).setUint32(0, i);',
    replace: '  new DataView(b.buffer).setUint32(0, i, true);',
    owner: UNIT('f_k(i) is HMAC-SHA-256(k, i as uint32 big-endian) mod p'),
  },
  {
    id: 'M20', what: 'the verifier’s Σ ν_i·f_k(i) shown as α·μ (display)',
    file: 'src/ui/auditPanel.ts',
    anchor: "h('dd', {}, h('code', { 'data-field': 'prf-sum' }, hex32(r.prfSum!)))",
    replace: "h('dd', {}, h('code', { 'data-field': 'prf-sum' }, hex32(r.alphaMu!)))",
    owner: CLAIM('the brief’s fixed audit: KAT A and B on the page'),
  },
  {
    id: 'M21', what: 'Theorem 4.3’s ω with n − l instead of n − l + 1 (display)',
    file: 'src/ui/limitsPanel.ts',
    anchor: 'l * Math.log10((rho * n) / (n - l + 1))',
    replace: 'l * Math.log10((rho * n) / (n - l))',
    owner: CLAIM('what is not covered: the extraction threshold'),
  },
  {
    id: 'M22', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
  // Review 2026-12-31 (docs/review-2026-12-31.md): S1 hit vs rejection, S2 payload vs wire bytes.
  {
    id: 'M23', what: 'review S1: the cancelling weight is off by one, so the two altered blocks no longer cancel',
    file: 'src/stats/trials.ts',
    anchor: "mode === 'alter' ? sub(0n, nuA) :",
    replace: "mode === 'alter' ? sub(1n, nuA) :",
    owner: CLAIM('two bad blocks that cancel (review S1)'),
  },
  {
    id: 'M24', what: 'review S1: the altering server changes each block by a different amount, so equal-and-opposite weights stop cancelling',
    file: 'src/server/sim.ts',
    anchor: "behaviour.kind === 'alter' && behaviour.blocks.has(i) ? mod(m + 1n) : m",
    replace: "behaviour.kind === 'alter' && behaviour.blocks.has(i) ? mod(m + BigInt(i + 1)) : m",
    owner: CLAIM('two bad blocks that cancel (review S1)'),
  },
  {
    id: 'M25', what: 'review S1: a_h with the sign of (−1)^h flipped',
    file: 'src/stats/trials.ts',
    anchor: "(h % 2 === 0 ? 1n : -1n)",
    replace: "(h % 2 === 0 ? -1n : 1n)",
    owner: UNIT('S1 a_h, the chance that h uniform non-zero weights sum to 0'),
  },
  {
    id: 'M26', what: 'review S1: ε bounded with P(at least one hit) instead of P(two or more)',
    file: 'src/stats/trials.ts',
    anchor: "epsMax: atLeastTwo / Number(p - 1n)",
    replace: "epsMax: exactDetection(n, d, c) / Number(p - 1n)",
    owner: UNIT('S1 rejection = hit − ε'),
  },
  {
    id: 'M27', what: 'review S1: P(exactly one hit) with one factor too many',
    file: 'src/stats/trials.ts',
    anchor: "for (let j = 0; j <= c - 2; j++)",
    replace: "for (let j = 0; j <= c - 1; j++)",
    owner: UNIT('S1 rejection = hit − ε'),
  },
  {
    id: 'M28', what: 'review S1: “hits the verifier accepted” counts accepted misses',
    file: 'src/ui/cheatPanel.ts',
    anchor: "const hitAccepted = res.records.filter((r) => r.hits > 0 && r.accepted).length;",
    replace: "const hitAccepted = res.records.filter((r) => r.hits === 0 && r.accepted).length;",
    owner: CLAIM('a cheating server: in the run every miss passed and every hit was rejected'),
  },
  {
    id: 'M29', what: 'review S2: the JSON reply size shown as the 32-byte payload',
    file: 'src/ui/hashPanel.ts',
    anchor: "const swJson = jsonBytes(response);",
    replace: "const swJson = 2 * ELEMENT_BYTES;",
    owner: CLAIM('why not just hash: the reply sizes follow'),
  },
  {
    id: 'M30', what: 'review S2: the challenge upload counted without its weights',
    file: 'src/ui/hashPanel.ts',
    anchor: "const upSw = q.length * (INDEX_BYTES + ELEMENT_BYTES);",
    replace: "const upSw = q.length * INDEX_BYTES;",
    owner: CLAIM('why not just hash: the reply sizes follow'),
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
