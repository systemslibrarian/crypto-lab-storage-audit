/**
 * The PRF f_k (invariant 1): f_k(i) = HMAC-SHA-256(key = k, msg = i as 4 bytes
 * big-endian), read as a 256-bit big-endian integer and reduced mod p.
 * HMAC runs on WebCrypto.
 */
import { bytesToBig, mod } from './field';

const keys = new WeakMap<Uint8Array, Promise<CryptoKey>>();

function hmacKey(key: Uint8Array): Promise<CryptoKey> {
  let k = keys.get(key);
  if (!k) {
    k = crypto.subtle.importKey('raw', Uint8Array.from(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    keys.set(key, k);
  }
  return k;
}

/** The exact PRF input for block i: uint32 big-endian. */
export function prfInput(i: number): Uint8Array<ArrayBuffer> {
  if (!Number.isInteger(i) || i < 0 || i > 0xffffffff) throw new RangeError('block index must be a uint32');
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, i);
  return b;
}

/** f_k(i) ∈ Z_p. */
export async function prf(key: Uint8Array, i: number): Promise<bigint> {
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(key), prfInput(i)));
  return mod(bytesToBig(mac));
}

/** f_k(0), …, f_k(n − 1). */
export async function prfAll(key: Uint8Array, n: number): Promise<bigint[]> {
  return Promise.all(Array.from({ length: n }, (_, i) => prf(key, i)));
}
