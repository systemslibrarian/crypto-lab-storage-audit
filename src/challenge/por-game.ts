/**
 * The Challenge: you are a storage server that has LOST block 0 of a client's
 * file — the block and its tag. The client audits you with a challenge that
 * always names block 0. Answer {"mu", "sigma"} so that the client's real
 * verifier accepts. Because block 0 is gone, every accepted answer is a forgery.
 *
 * oracle.audit() (no arguments, once per game) returns everything a server
 * holds: blocks 1–15 of the audited file and their tags, all 16 blocks and tags
 * of a second file from the same client, the previous audit's challenge and the
 * response the server gave back when it still had block 0, and the current
 * challenge. Field elements travel as lowercase hex strings.
 *
 * Exercises — each a way to get Shacham–Waters wrong, and the scheme itself:
 *   no-prf              tags are σ_i = α·m_i, with no PRF term;
 *   reused-key          the second file was tagged with the same α and PRF key;
 *   replayed-challenge  the client reuses its previous challenge (a fixed seed);
 *   sw-private          the scheme as published: fresh α and k per file, fresh challenges.
 *
 * Exact best success: 1, 1, 1, 0 (the last is a guess of σ, one in p).
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { bytesToBig, hex32, mod, P, parseElement } from '../por/field';
import { PrivateVerifier, toWire, type Challenge } from '../por/audit';
import type { ClientState } from '../por/params';
import { prfAll } from '../por/prf';
import { sigmaOf } from '../por/tag';
import { StorageServer } from '../server/sim';

export const EXERCISES = {
  'no-prf': { label: 'Tags without the PRF: σ = α·m' },
  'reused-key': { label: 'Two files under one key' },
  'replayed-challenge': { label: 'A challenge used twice' },
  'sw-private': { label: 'Shacham–Waters as published' },
} as const satisfies Record<string, { label: string }>;
export type ExerciseId = keyof typeof EXERCISES;

export const BLOCKS = 16;
export const LOST = 0;
export const CHALLENGE_SIZE = 4;
const B = 15;
/** Fixed byte layout, so the page and the Python kit draw the same game from the same bytes. */
export const LAYOUT = {
  fileA: [0, 240], fileB: [240, 480], alphaA: [480, 496], keyA: [496, 528], alphaB: [528, 544], keyB: [544, 576],
  prevOrder: [576, 591], prevNu: [591, 655], curOrder: [655, 670], curNu: [670, 734],
} as const;
export const GAME_BYTES = 734;

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export const AUDIT_MESSAGE = 'oracle.audit() takes no arguments and may be called once per game.';
export const RETURN_MESSAGE = 'Return {"mu": <hex>, "sigma": <hex>}: each 1 to 32 lowercase hex digits, a value below p = 2^127 − 1.';
export const FIRST_MESSAGE = 'Call oracle.audit() first: it gives you the challenge.';
export const CLOSED_MESSAGE = 'This game is already closed.';

export interface PorAnswer { readonly mu: string; readonly sigma: string }

const slice = (b: Uint8Array, [s, e]: readonly [number, number]): Uint8Array => b.subarray(s, e);
/** An element of Z_p \ {0} from 16 bytes: top bit cleared, 0 read as 1 (a fixed byte count; the bias is below 2^−126). */
export const elementOf = (b: Uint8Array): bigint => {
  const c = Uint8Array.from(b);
  c[0] &= 0x7f;
  const x = mod(bytesToBig(c));
  return x === 0n ? 1n : x;
};
const blocksOf = (b: Uint8Array): bigint[] => Array.from({ length: BLOCKS }, (_, i) => bytesToBig(b.subarray(i * B, (i + 1) * B)));

/** Block 0 and three others: blocks 1–15 sorted by their order byte (ties by index), the first three, ascending. */
export function challengeOf(order: Uint8Array, nus: Uint8Array): Challenge {
  const others = Array.from({ length: BLOCKS - 1 }, (_, j) => j + 1)
    .sort((a, b) => order[a - 1] - order[b - 1] || a - b)
    .slice(0, CHALLENGE_SIZE - 1)
    .sort((a, b) => a - b);
  return [LOST, ...others].map((i, j) => ({ i, nu: elementOf(nus.subarray(16 * j, 16 * j + 16)) }));
}

interface FileKeys { readonly alpha: bigint; readonly key: Uint8Array; readonly f: bigint[] }

export interface GameSetup {
  readonly blocksA: bigint[];
  readonly tagsA: bigint[];
  readonly blocksB: bigint[];
  readonly tagsB: bigint[];
  readonly previous: Challenge;
  readonly current: Challenge;
  readonly stateA: ClientState;
  readonly prfA: bigint[];
}

/** Draw one game from its bytes. */
export async function gameFrom(id: ExerciseId, bytes: Uint8Array): Promise<GameSetup> {
  const keysOf = async (alphaBytes: Uint8Array, key: Uint8Array): Promise<FileKeys> => {
    const k = Uint8Array.from(key);
    // In no-prf the tags carry no PRF term: f is identically zero.
    return { alpha: elementOf(alphaBytes), key: k, f: id === 'no-prf' ? new Array<bigint>(BLOCKS).fill(0n) : await prfAll(k, BLOCKS) };
  };
  const a = await keysOf(slice(bytes, LAYOUT.alphaA), slice(bytes, LAYOUT.keyA));
  const b = id === 'reused-key' ? a : await keysOf(slice(bytes, LAYOUT.alphaB), slice(bytes, LAYOUT.keyB));
  const blocksA = blocksOf(slice(bytes, LAYOUT.fileA));
  const blocksB = blocksOf(slice(bytes, LAYOUT.fileB));
  const previous = challengeOf(slice(bytes, LAYOUT.prevOrder), slice(bytes, LAYOUT.prevNu));
  const current = id === 'replayed-challenge' ? previous : challengeOf(slice(bytes, LAYOUT.curOrder), slice(bytes, LAYOUT.curNu));
  const stateA: ClientState = { alpha: a.alpha, prfKey: a.key, n: BLOCKS, k: BLOCKS, p: P, fileBytes: BLOCKS * B, points: blocksA.map((_, i) => i + 1), fileId: 'challenge' };
  return {
    blocksA,
    tagsA: blocksA.map((m, i) => sigmaOf(a.alpha, m, a.f[i])),
    blocksB,
    tagsB: blocksB.map((m, i) => sigmaOf(b.alpha, m, b.f[i])),
    previous,
    current,
    stateA,
    prfA: a.f,
  };
}

const wireQ = (q: Challenge): [number, string][] => toWire(q).map(({ i, nu }) => [i, nu]);
const hexMap = (xs: readonly bigint[]): Record<string, string> => Object.fromEntries(xs.flatMap((x, i) => (i === LOST ? [] : [[String(i), hex32(x)]])));

/** What the server holds and is asked: the view oracle.audit() returns. */
export function viewOf(g: GameSetup): Record<string, unknown> {
  // The previous audit was answered while the server still had block 0.
  const before = new StorageServer({ n: BLOCKS, blocks: g.blocksA, tags: g.tagsA }).respond(toWire(g.previous));
  return {
    p: hex32(P),
    lost: LOST,
    blocks: hexMap(g.blocksA),
    tags: hexMap(g.tagsA),
    other: { blocks: g.blocksB.map(hex32), tags: g.tagsB.map(hex32) },
    previous: { challenge: wireQ(g.previous), mu: before.mu, sigma: before.sigma },
    challenge: wireQ(g.current),
  };
}

export async function createPorGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<PorAnswer>> {
  if (!(id in EXERCISES)) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const g = await gameFrom(id, Uint8Array.from(bytes));
  const verifier = new PrivateVerifier(g.stateA, () => new Uint8Array(0), g.prfA);
  const transcript: StudentQuery[] = [];
  let audited = false;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): PorAnswer => {
    checkOpen();
    if (!audited) return fail(new Error(FIRST_MESSAGE));
    const ok = typeof raw === 'object' && raw !== null && !Array.isArray(raw) && Object.keys(raw).sort().join() === 'mu,sigma';
    const { mu, sigma } = (ok ? raw : {}) as Record<string, unknown>;
    if (!ok || parseElement(mu) === null || parseElement(sigma) === null) return fail(new TypeError(RETURN_MESSAGE));
    return { mu: mu as string, sigma: sigma as string };
  };
  return {
    oracles: Object.freeze({
      audit: async (argument: unknown) => {
        checkOpen();
        const noArgs = argument === undefined || (Array.isArray(argument) && argument.length === 0);
        if (!noArgs || audited) return fail(new RangeError(AUDIT_MESSAGE));
        audited = true;
        transcript.push({ method: 'audit', input: 'no arguments', output: `challenge on blocks ${g.current.map((x) => x.i).join(', ')}` });
        return viewOf(g) as unknown as WireValue;
      },
    }),
    parseResult,
    finish: async (answer: PorAnswer) => {
      const a = parseResult(answer);
      closed = true;
      const result = await verifier.verify(g.current, a);
      const won = result.accepted;
      return {
        won,
        title: won ? 'Accepted: a forged audit' : 'Rejected',
        detail: won
          ? 'The client’s verifier accepted your answer to a challenge on block 0, which you no longer have.'
          : 'The client’s verifier found σ ≠ α·μ + Σ ν_i·f_k(i).',
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id, challenged: g.current.map((x) => x.i).join(' '), accepted: won },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
