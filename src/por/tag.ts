/**
 * Encode and tag (Shacham–Waters, private verification, §3.2 with s = 1):
 *
 *   1. erasure-code the file: bytes → 15-byte data blocks → Reed–Solomon, rate 1/2;
 *   2. pick a fresh α ∈ Z_p and PRF key k for this file;
 *   3. tag every coded block: σ_i = α · m_i + f_k(i)  (mod p).
 *
 * The server receives the coded blocks and their tags (a StoredFile) and
 * nothing else; the client keeps the ClientState.
 */
import { add, BLOCK_BYTES, bigToBytes, bytesToBig, mul, P, toHex } from './field';
import { keygen, RATE, type ClientState, type RandomBytes, webRandom } from './params';
import { prf } from './prf';
import { rsEncode } from './rs';

/** What the server stores: coded blocks and tags. No α, no key. */
export interface StoredFile {
  readonly n: number;
  readonly blocks: readonly bigint[];
  readonly tags: readonly bigint[];
}

/** σ_i = α · m_i + f_k(i) mod p, given f_k(i). */
export const sigmaOf = (alpha: bigint, m: bigint, f: bigint): bigint => add(mul(alpha, m), f);

/** σ_i for one block, computing f_k(i). */
export async function tagBlock(alpha: bigint, prfKey: Uint8Array, i: number, m: bigint): Promise<bigint> {
  return sigmaOf(alpha, m, await prf(prfKey, i));
}

/** Tags for every block. */
export async function tagAll(alpha: bigint, prfKey: Uint8Array, blocks: readonly bigint[]): Promise<bigint[]> {
  return Promise.all(blocks.map((m, i) => tagBlock(alpha, prfKey, i, m)));
}

/** Split bytes into 15-byte big-endian data blocks; the last is zero-padded. */
export function bytesToBlocks(bytes: Uint8Array): bigint[] {
  if (bytes.length === 0) throw new RangeError('the file is empty');
  const out: bigint[] = [];
  for (let at = 0; at < bytes.length; at += BLOCK_BYTES) {
    const chunk = new Uint8Array(BLOCK_BYTES);
    chunk.set(bytes.subarray(at, at + BLOCK_BYTES));
    out.push(bytesToBig(chunk));
  }
  return out;
}

/** Undo bytesToBlocks. Null when a block is not a 15-byte value (the rebuilt data is wrong). */
export function blocksToBytes(blocks: readonly bigint[], fileBytes: number): Uint8Array | null {
  const out = new Uint8Array(blocks.length * BLOCK_BYTES);
  for (const [j, m] of blocks.entries()) {
    if (m < 0n || m >= 1n << BigInt(8 * BLOCK_BYTES)) return null;
    out.set(bigToBytes(m, BLOCK_BYTES), j * BLOCK_BYTES);
  }
  if (fileBytes > out.length || out.subarray(fileBytes).some((b) => b !== 0)) return null;
  return out.slice(0, fileBytes);
}

export interface Encoded {
  readonly state: ClientState;
  readonly stored: StoredFile;
  /** The k data blocks before coding (for display). */
  readonly data: readonly bigint[];
}

/** The whole client-side setup: erasure-code, choose keys, tag. */
export async function encodeFile(bytes: Uint8Array, random: RandomBytes = webRandom): Promise<Encoded> {
  const data = bytesToBlocks(bytes);
  const k = data.length;
  const n = (k * RATE.den) / RATE.num;
  const blocks = rsEncode(data, n);
  const { alpha, prfKey } = keygen(random);
  const tags = await tagAll(alpha, prfKey, blocks);
  const state: ClientState = {
    alpha,
    prfKey,
    n,
    k,
    p: P,
    fileBytes: bytes.length,
    points: blocks.map((_, i) => i + 1),
    fileId: toHex(random(8)),
  };
  return { state, stored: { n, blocks, tags }, data };
}
