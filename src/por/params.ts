/**
 * Parameters and the client's state (brief FACTS 4).
 *
 * Shacham and Waters, private-verification scheme (§3.2, with one sector per
 * block, s = 1): the client keeps a per-file secret α ∈ Z_p and a per-file PRF
 * key k. In the paper both travel inside an encrypted, MACed file tag
 * t = n ‖ Enc(k ‖ α) ‖ MAC(…); this lab keeps them in the page's memory instead
 * and never stores them anywhere (recorded in docs/decisions.md).
 */
import { bytesToBig, ELEMENT_BYTES, P } from './field';

export type RandomBytes = (n: number) => Uint8Array;
/** The only random source the page uses: crypto.getRandomValues. */
export const webRandom: RandomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

/** Erasure-code rate ρ = k / n: any k of the n coded blocks rebuild the file. */
export const RATE = { num: 1, den: 2 } as const;
/** Bytes in a PRF key. */
export const PRF_KEY_BYTES = 32;

export interface ClientState {
  /** α, the per-file secret multiplier. */
  readonly alpha: bigint;
  /** k, the per-file HMAC-SHA-256 key (32 bytes). */
  readonly prfKey: Uint8Array;
  /** n, the number of coded blocks stored at the server. */
  readonly n: number;
  /** k, the number of data blocks; the code has rate k/n. */
  readonly k: number;
  /** The field modulus p. */
  readonly p: bigint;
  /** Original file length in bytes (the last data block is zero-padded). */
  readonly fileBytes: number;
  /** Evaluation points: block i (0-based) is the code polynomial's value at x = i + 1. */
  readonly points: readonly number[];
  /** A random identifier the client gives this file. */
  readonly fileId: string;
}

/**
 * A uniform element of Z_p \ {0}, by rejection: draw 16 bytes, clear the top
 * bit (so the value is below 2^127), reject p itself and 0.
 */
export function randomElement(random: RandomBytes): bigint {
  for (;;) {
    const b = random(ELEMENT_BYTES);
    if (!(b instanceof Uint8Array) || b.length !== ELEMENT_BYTES) throw new Error('Random source returned an invalid byte string.');
    b[0] &= 0x7f;
    const x = bytesToBig(b);
    if (x !== 0n && x < P) return x;
  }
}

/** A fresh client secret for one file: α and k. */
export function keygen(random: RandomBytes = webRandom): { alpha: bigint; prfKey: Uint8Array } {
  const prfKey = random(PRF_KEY_BYTES);
  if (!(prfKey instanceof Uint8Array) || prfKey.length !== PRF_KEY_BYTES) throw new Error('Random source returned an invalid byte string.');
  return { alpha: randomElement(random), prfKey: Uint8Array.from(prfKey) };
}
