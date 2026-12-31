/**
 * The audit (Shacham–Waters §1.1 and §3.2, s = 1).
 *
 *   Challenge  Q = {(i, ν_i)}: c distinct block indices drawn uniformly without
 *              replacement, each with a weight ν_i drawn uniformly from Z_p \ {0}.
 *   Response   μ = Σ ν_i · m_i  and  σ = Σ ν_i · σ_i   (mod p), computed by the server.
 *   Verify     σ  =  α · μ + Σ ν_i · f_k(i)   (mod p).
 *
 * Wire encoding (batch requirement 4): a challenge is a list of {i, nu} with i a
 * JSON integer and nu 32 lowercase hex digits; a response is {mu, sigma}, each
 * 1–32 lowercase hex digits. The verifier parses the response strictly: a value
 * that is not hex, or not below p, is MALFORMED and the audit fails closed
 * (§3.2: "If parsing fails, fail by emitting 0").
 */
import { add, hex32, inField, mul, P, parseElement } from './field';
import { randomElement, type ClientState, type RandomBytes, webRandom } from './params';
import { prf } from './prf';

export interface ChallengeItem { readonly i: number; readonly nu: bigint }
export type Challenge = readonly ChallengeItem[];
export interface WireChallengeItem { readonly i: number; readonly nu: string }
export interface WireResponse { readonly mu: unknown; readonly sigma: unknown }

export const SIZE_MESSAGE = 'A challenge must name at least one block: challenge size 0 is refused.';
export const RANGE_MESSAGE = 'Every challenged index must be a whole number from 0 to n − 1.';
export const DISTINCT_MESSAGE = 'Challenged indices must be distinct.';
export const WEIGHT_MESSAGE = 'Every weight ν must be an element of Z_p other than 0.';
export const MALFORMED_MESSAGE = 'Malformed response: μ and σ must each be an element of Z_p (hex, below p).';

export class ChallengeError extends RangeError {}

/** A uniform integer in [0, bound), by rejection on 32-bit draws. */
export function randomIndex(bound: number, random: RandomBytes): number {
  if (!Number.isInteger(bound) || bound < 1 || bound > 2 ** 32) throw new RangeError('bad bound');
  const limit = 2 ** 32 - (2 ** 32 % bound);
  for (;;) {
    const b = random(4);
    const x = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
    if (x < limit) return x % bound;
  }
}

/** Check a challenge before it is sent. Returns the refusal, or null when it is well formed. */
export function challengeProblem(q: Challenge, n: number): string | null {
  if (q.length === 0) return SIZE_MESSAGE;
  if (q.some(({ i }) => !Number.isInteger(i) || i < 0 || i >= n)) return RANGE_MESSAGE;
  if (new Set(q.map(({ i }) => i)).size !== q.length) return DISTINCT_MESSAGE;
  if (q.some(({ nu }) => !inField(nu) || nu === 0n)) return WEIGHT_MESSAGE;
  return null;
}

/** c distinct indices from [0, n), uniform without replacement (partial Fisher–Yates), each with a fresh weight. */
export function sampleChallenge(n: number, c: number, random: RandomBytes = webRandom): Challenge {
  if (!Number.isInteger(c) || c < 1) throw new ChallengeError(SIZE_MESSAGE);
  if (!Number.isInteger(n) || c > n) throw new ChallengeError(`A challenge can name at most n = ${n} distinct blocks.`);
  const pool = Array.from({ length: n }, (_, i) => i);
  const q: ChallengeItem[] = [];
  for (let j = 0; j < c; j++) {
    const r = j + randomIndex(n - j, random);
    [pool[j], pool[r]] = [pool[r], pool[j]];
    q.push({ i: pool[j], nu: randomElement(random) });
  }
  return q;
}

export const toWire = (q: Challenge): WireChallengeItem[] => q.map(({ i, nu }) => ({ i, nu: hex32(nu) }));

export interface CheckRow { readonly key: string; readonly ok: boolean; readonly enforced: boolean; readonly text: string }

export interface AuditResult {
  readonly accepted: boolean;
  readonly rows: CheckRow[];
  /** Present when the response parsed: the two sides of the equation. */
  readonly mu?: bigint;
  readonly sigma?: bigint;
  readonly alphaMu?: bigint;
  readonly prfSum?: bigint;
  readonly rhs?: bigint;
  readonly reason?: string;
}

/**
 * // [extension] point: the public-verification scheme of Shacham and Waters
 * (§3.3, BLS signatures on a pairing-friendly curve) would be a second
 * implementation of this interface, verifying with a public key instead of
 * α and k. It is not built here.
 */
export interface Verifier {
  challenge(c: number): Challenge;
  verify(q: Challenge, response: WireResponse): Promise<AuditResult>;
}

/** The private verifier: it alone holds α and the PRF key. */
export class PrivateVerifier implements Verifier {
  /**
   * `prfCache`, when given, holds f_k(0 … n−1) as computed while tagging; the
   * long simulations reuse it instead of recomputing the same HMACs.
   */
  constructor(private readonly state: ClientState, private readonly random: RandomBytes = webRandom, private readonly prfCache?: readonly bigint[]) {}

  challenge(c: number): Challenge {
    return sampleChallenge(this.state.n, c, this.random);
  }

  private f(i: number): Promise<bigint> | bigint {
    return this.prfCache ? this.prfCache[i] : prf(this.state.prfKey, i);
  }

  async verify(q: Challenge, response: WireResponse): Promise<AuditResult> {
    const problem = challengeProblem(q, this.state.n);
    const rows: CheckRow[] = [{ key: 'challenge', ok: problem === null, enforced: true, text: `The challenge named ${q.length} distinct blocks inside the file, each with a non-zero weight` }];
    if (problem) return { accepted: false, rows, reason: problem };
    const mu = parseElement(response?.mu);
    const sigma = parseElement(response?.sigma);
    const parsed = mu !== null && sigma !== null;
    rows.push({ key: 'parse', ok: parsed, enforced: true, text: 'The response parsed: μ and σ are each an element of Z_p' });
    if (!parsed) return { accepted: false, rows, reason: MALFORMED_MESSAGE };
    let prfSum = 0n;
    for (const { i, nu } of q) prfSum = add(prfSum, mul(nu, await this.f(i)));
    const alphaMu = mul(this.state.alpha, mu);
    const rhs = add(alphaMu, prfSum);
    const equal = sigma === rhs;
    rows.push({ key: 'equation', ok: equal, enforced: true, text: 'σ = α·μ + Σ ν_i·f_k(i) (mod p)' });
    return { accepted: equal, rows, mu, sigma, alphaMu, prfSum, rhs, reason: equal ? undefined : 'σ ≠ α·μ + Σ ν_i·f_k(i)' };
  }
}

/** p, re-exported for the page's labels. */
export { P };
