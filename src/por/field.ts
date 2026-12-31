/**
 * Arithmetic in Z_p for p = 2^127 − 1, the Mersenne prime the brief fixes
 * (invariant 1). Every block, tag, coefficient, μ and σ is an element of Z_p.
 *
 * Encodings (batch requirement 4):
 *   - a field element on the wire and on the page: 16 bytes big-endian,
 *     printed as 32 lowercase hex digits;
 *   - a data block: 15 bytes of the file read as a big-endian integer
 *     (< 2^120, so always < p);
 *   - a block index in the PRF input: 4 bytes big-endian (uint32).
 */

/** The field modulus, p = 2^127 − 1. */
export const P = (1n << 127n) - 1n;
/** Bytes in one data block: 15, so a block is always below p. */
export const BLOCK_BYTES = 15;
/** Bytes in one encoded field element. */
export const ELEMENT_BYTES = 16;

export const mod = (x: bigint): bigint => {
  const r = x % P;
  return r < 0n ? r + P : r;
};
export const add = (a: bigint, b: bigint): bigint => mod(a + b);
export const sub = (a: bigint, b: bigint): bigint => mod(a - b);
export const mul = (a: bigint, b: bigint): bigint => mod(a * b);

/** a^e mod p, square and multiply. */
export function pow(a: bigint, e: bigint): bigint {
  let base = mod(a);
  let r = 1n;
  let k = e;
  while (k > 0n) {
    if (k & 1n) r = (r * base) % P;
    base = (base * base) % P;
    k >>= 1n;
  }
  return r;
}

/** The inverse of a non-zero element (Fermat: a^(p−2)). */
export function inv(a: bigint): bigint {
  if (mod(a) === 0n) throw new RangeError('zero has no inverse in Z_p');
  return pow(a, P - 2n);
}

/** True for a canonical element: an integer with 0 ≤ x < p. */
export const inField = (x: unknown): x is bigint => typeof x === 'bigint' && x >= 0n && x < P;

export function bytesToBig(b: Uint8Array): bigint {
  let x = 0n;
  for (const v of b) x = (x << 8n) | BigInt(v);
  return x;
}

export function bigToBytes(x: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = x;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) throw new RangeError(`value does not fit in ${length} bytes`);
  return out;
}

/** A field element as 32 lowercase hex digits (16 bytes big-endian). */
export const hex32 = (x: bigint): string => x.toString(16).padStart(32, '0');

/**
 * Strictly parse a field element sent across a module boundary: 1 to 32
 * lowercase hex digits whose value is below p. Anything else is malformed.
 */
export function parseElement(text: unknown): bigint | null {
  if (typeof text !== 'string' || !/^[0-9a-f]{1,32}$/.test(text)) return null;
  const x = BigInt(`0x${text}`);
  return x < P ? x : null;
}

export const toHex = (b: Uint8Array): string => Array.from(b, (v) => v.toString(16).padStart(2, '0')).join('');
export function fromHex(h: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(h)) throw new TypeError('not hex');
  return Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
}
