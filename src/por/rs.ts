/**
 * A systematic Reed–Solomon erasure code over Z_p (brief FACT 1a).
 *
 * The k data blocks d_0 … d_{k−1} are the values at x = 1 … k of the unique
 * polynomial f of degree < k through them. The coded file is f(1), …, f(n):
 * the first k coded blocks ARE the data (systematic), the remaining n − k are
 * parity. Any k coded blocks, with their positions, determine f — and so the
 * data — by Lagrange interpolation; k − 1 blocks leave f undetermined. With
 * rate 1/2 (n = 2k) the file survives the loss of any half of the blocks.
 */
import { add, inv, mod, mul, sub } from './field';

/** Evaluate at x the polynomial of degree < xs.length through the points (xs[j], ys[j]). */
export function lagrangeAt(xs: readonly bigint[], ys: readonly bigint[], x: bigint): bigint {
  if (xs.length !== ys.length || xs.length === 0) throw new RangeError('need matching, non-empty point lists');
  if (new Set(xs.map(String)).size !== xs.length) throw new RangeError('interpolation points must be distinct');
  let acc = 0n;
  for (let j = 0; j < xs.length; j++) {
    let num = 1n;
    let den = 1n;
    for (let m = 0; m < xs.length; m++) {
      if (m === j) continue;
      num = mul(num, sub(x, xs[m]));
      den = mul(den, sub(xs[j], xs[m]));
    }
    acc = add(acc, mul(ys[j], mul(num, inv(den))));
  }
  return acc;
}

/** The evaluation point of coded block i (0-based). */
export const pointOf = (i: number): bigint => BigInt(i + 1);

/** Encode k data blocks into n ≥ k coded blocks: f(1), …, f(n). */
export function rsEncode(data: readonly bigint[], n: number): bigint[] {
  const k = data.length;
  if (k < 1 || !Number.isInteger(n) || n < k) throw new RangeError('need 1 ≤ k ≤ n');
  const xs = data.map((_, i) => pointOf(i));
  const ys = data.map(mod);
  return Array.from({ length: n }, (_, i) => (i < k ? ys[i] : lagrangeAt(xs, ys, pointOf(i))));
}

export type DecodeResult =
  | { readonly ok: true; readonly data: bigint[]; readonly used: number[]; readonly consistent: boolean }
  | { readonly ok: false; readonly have: number; readonly need: number };

/**
 * Rebuild the k data blocks from whichever coded blocks survive.
 * Fewer than k survivors: fails, and says how many it had and needed.
 * More than k: interpolates through the first k (by index) and reports
 * whether every other survivor lies on the same polynomial.
 */
export function rsDecode(survivors: ReadonlyMap<number, bigint>, k: number): DecodeResult {
  const idx = [...survivors.keys()].sort((a, b) => a - b);
  if (idx.length < k) return { ok: false, have: idx.length, need: k };
  const used = idx.slice(0, k);
  const xs = used.map(pointOf);
  const ys = used.map((i) => survivors.get(i)!);
  const data = Array.from({ length: k }, (_, i) => lagrangeAt(xs, ys, pointOf(i)));
  const consistent = idx.slice(k).every((i) => lagrangeAt(xs, ys, pointOf(i)) === survivors.get(i));
  return { ok: true, data, used, consistent };
}
