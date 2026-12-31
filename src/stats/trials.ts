/**
 * Detection probability (Ateniese et al., CCS 2007, §5.1) and the measured
 * detection rate of real audits.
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
import { BLOCK_BYTES, bytesToBig } from '../por/field';
import { PrivateVerifier, toWire, type WireChallengeItem } from '../por/audit';
import type { ClientState, RandomBytes } from '../por/params';
import type { ServerResponse, StorageServer } from '../server/sim';

function check(n: number, d: number, c: number): void {
  for (const [name, v] of [['n', n], ['d', d], ['c', c]] as const) if (!Number.isInteger(v) || v < 0) throw new RangeError(`${name} must be a whole number`);
  if (d > n || c > n) throw new RangeError('need d ≤ n and c ≤ n');
}

/** Exact P(detect), sampling without replacement. */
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

/** The smallest c with exact P(detect) ≥ target, or null if none. */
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
