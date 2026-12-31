/**
 * Hit probability (Ateniese et al., CCS 2007, §5.1, who call it the detection
 * probability), the rejection probability of the lab's two servers, and the
 * measured rates of real audits.
 *
 * Three different statements (outside review of 2026-12-31, finding S1):
 *   hit        P(the challenge names at least one bad block) — the exact
 *              hypergeometric value below; a property of the sampling alone.
 *   rejection  P(the verifier rejects). A hit is necessary for rejection but not
 *              sufficient: with h bad blocks challenged, the altering server is
 *              accepted exactly when the weights on them sum to 0 mod p (the
 *              dropping server when Σ ν_i·f_k(i) = 0), which uniform non-zero
 *              weights do with probability a_h ≤ 1/(p − 1). So
 *              rejection = hit − ε with 0 ≤ ε ≤ P(two or more hits)/(p − 1).
 *   retrievability  Shacham–Waters Theorem 4.3, about an extractor; nothing an
 *              experiment of single audits measures (exhibit 07).
 *
 * With n blocks, d of them corrupted, and c distinct blocks challenged
 * uniformly without replacement, the audit misses every corrupted block with
 * probability C(n − d, c) / C(n, c), so
 *
 *     P(detect) = 1 − C(n − d, c)/C(n, c) = 1 − Π_{j=0}^{c−1} (n − d − j)/(n − j)   exactly;
 *     1 − (1 − d/n)^c                                                              is the with-replacement approximation,
 *
 * and Ateniese et al. bound it: 1 − ((n − d)/n)^c ≤ P ≤ 1 − ((n − c + 1 − d)/(n − c + 1))^c.
 */
import { BLOCK_BYTES, bytesToBig, inv, mul, sub } from '../por/field';
import { PrivateVerifier, toWire, type WireChallengeItem } from '../por/audit';
import type { ClientState, RandomBytes } from '../por/params';
import type { ServerResponse, StorageServer } from '../server/sim';

function check(n: number, d: number, c: number): void {
  for (const [name, v] of [['n', n], ['d', d], ['c', c]] as const) if (!Number.isInteger(v) || v < 0) throw new RangeError(`${name} must be a whole number`);
  if (d > n || c > n) throw new RangeError('need d ≤ n and c ≤ n');
}

/** Exact P(hit) — at least one bad block challenged — sampling without replacement. */
export function exactDetection(n: number, d: number, c: number): number {
  check(n, d, c);
  if (c > n - d) return 1;
  let miss = 1;
  for (let j = 0; j < c; j++) miss *= (n - d - j) / (n - j);
  return 1 - miss;
}

/** The with-replacement approximation 1 − (1 − d/n)^c. */
export function approxDetection(n: number, d: number, c: number): number {
  check(n, d, c);
  return 1 - (1 - d / n) ** c;
}

/** Ateniese et al.'s bounds on the exact value. */
export function pdpBounds(n: number, d: number, c: number): { lo: number; hi: number } {
  check(n, d, c);
  if (c === 0) return { lo: 0, hi: 0 };
  return { lo: 1 - ((n - d) / n) ** c, hi: c > n - d ? 1 : 1 - ((n - c + 1 - d) / (n - c + 1)) ** c };
}

/**
 * The first two terms of the hypergeometric distribution of h, the number of bad
 * blocks a challenge names: P(h = 0), P(h = 1), and the rest, P(h ≥ 2).
 * P(h = 1) = d·C(n − d, c − 1)/C(n, c) = (d·c/n)·Π_{j=0}^{c−2} (n − d − j)/(n − 1 − j).
 */
export function hitsHead(n: number, d: number, c: number): { none: number; one: number; atLeastTwo: number } {
  check(n, d, c);
  const none = 1 - exactDetection(n, d, c);
  let one = 0;
  if (d > 0 && c > 0) {
    one = (d * c) / n;
    for (let j = 0; j <= c - 2; j++) one *= (n - d - j) / (n - 1 - j);
  }
  // Two hits need two bad blocks and two challenged ones; say so exactly rather than leave float dust.
  return { none, one, atLeastTwo: d < 2 || c < 2 ? 0 : Math.max(0, 1 - none - one) };
}

/**
 * a_h: the probability that h independent weights, uniform on Z_p \ {0}, sum to
 * 0 mod p — the chance that h challenged bad blocks cancel. Exact rational:
 * a_h = ((p − 1)^(h−1) + (−1)^h) / (p·(p − 1)^(h−1)). a_1 = 0, a_2 = 1/(p − 1),
 * and a_h ≤ 1/(p − 1) for every h.
 */
export function cancelProbability(h: number, p: bigint): { num: bigint; den: bigint } {
  if (!Number.isInteger(h) || h < 1) throw new RangeError('h must be a whole number ≥ 1');
  const q = (p - 1n) ** BigInt(h - 1);
  return { num: q + (h % 2 === 0 ? 1n : -1n), den: p * q };
}

/**
 * The gap between hit and rejection for the lab's servers: rejection = hit − ε,
 * 0 ≤ ε ≤ epsMax = P(h ≥ 2)/(p − 1). (For the dropping server this assumes
 * f_k(i) ≠ 0 for every dropped block, which fails with probability 1/p each.)
 */
export function rejectionGap(n: number, d: number, c: number, p: bigint): { hit: number; atLeastTwo: number; epsMax: number } {
  const { atLeastTwo } = hitsHead(n, d, c);
  return { hit: exactDetection(n, d, c), atLeastTwo, epsMax: atLeastTwo / Number(p - 1n) };
}

/**
 * The second weight of a challenge on two bad blocks a and b that makes the
 * aggregate verify anyway. Altering server (each block + 1): ν_b = −ν_a.
 * Dropping server (block and tag answered as 0): the check misses ν_a·f_k(a) + ν_b·f_k(b),
 * so ν_b = −ν_a·f_k(a)/f_k(b).
 */
export function cancellingWeight(mode: 'drop' | 'alter', nuA: bigint, fA: bigint, fB: bigint): bigint {
  return mode === 'alter' ? sub(0n, nuA) : sub(0n, mul(nuA, mul(fA, inv(fB))));
}

/** The smallest c with exact P(hit) ≥ target, or null if none. */
export function smallestC(n: number, d: number, target: number): number | null {
  for (let c = 1; c <= n; c++) if (exactDetection(n, d, c) >= target) return c;
  return null;
}

/**
 * The lab's test file: block i is the first 15 bytes of SHA-256("block" ‖ i in
 * decimal ASCII), read big-endian (the brief's convention).
 */
export async function testBlocks(n: number): Promise<bigint[]> {
  const enc = new TextEncoder();
  return Promise.all(Array.from({ length: n }, async (_, i) => bytesToBig(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(`block${i}`))).subarray(0, BLOCK_BYTES))));
}

export interface AuditRecord {
  /** How many challenged blocks were ones the server dropped or altered. */
  readonly hits: number;
  /** The verifier's decision. */
  readonly accepted: boolean;
}

export interface RunOutcome {
  readonly records: AuditRecord[];
  /** False when the budget ran out (or the run was stopped) before N audits. */
  readonly completed: boolean;
  /** The first audit's exchange, so it can be re-checked by other code. */
  readonly first?: { readonly challenge: WireChallengeItem[]; readonly response: ServerResponse };
}

/**
 * Run audits one after another: a fresh challenge, the server's real
 * response, the verifier's real check. Stops early, incomplete, when
 * `shouldStop` says so (time budget or cancel).
 */
export async function runAudits(opts: {
  state: ClientState;
  server: StorageServer;
  corrupted: ReadonlySet<number>;
  c: number;
  audits: number;
  random: RandomBytes;
  prfCache?: readonly bigint[];
  shouldStop?: () => boolean;
  onProgress?: (done: number) => void;
}): Promise<RunOutcome> {
  const verifier = new PrivateVerifier(opts.state, opts.random, opts.prfCache);
  const records: AuditRecord[] = [];
  let first: RunOutcome['first'];
  for (let a = 0; a < opts.audits; a++) {
    if (opts.shouldStop?.()) return { records, completed: false, first };
    const q = verifier.challenge(opts.c);
    const wire = toWire(q);
    const response = opts.server.respond(wire);
    first ??= { challenge: wire, response };
    const result = await verifier.verify(q, response);
    records.push({ hits: q.filter(({ i }) => opts.corrupted.has(i)).length, accepted: result.accepted });
    if (a % 25 === 24) opts.onProgress?.(a + 1);
  }
  return { records, completed: true, first };
}
