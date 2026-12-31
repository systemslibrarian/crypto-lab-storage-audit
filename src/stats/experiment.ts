/**
 * Exhibit 04's experiment: a file of n test blocks, tagged under fresh keys,
 * given to a server that drops (or alters) d of them; then audits.
 */
import { hex32, P, toHex } from '../por/field';
import { randomIndex, type WireChallengeItem } from '../por/audit';
import { keygen, type ClientState, type RandomBytes } from '../por/params';
import { prfAll } from '../por/prf';
import { sigmaOf, type StoredFile } from '../por/tag';
import { StorageServer, type ServerResponse } from '../server/sim';
import { runAudits, testBlocks, type AuditRecord } from './trials';

export type Mode = 'drop' | 'alter';

export interface Setup {
  readonly state: ClientState;
  readonly stored: StoredFile;
  readonly prfCache: bigint[];
  readonly corrupted: ReadonlySet<number>;
  readonly server: StorageServer;
}

/** d distinct indices from [0, n), uniform: the blocks the server loses or changes. */
export function pickBlocks(n: number, d: number, random: RandomBytes): Set<number> {
  if (!Number.isInteger(d) || d < 0 || d > n) throw new RangeError('need 0 ≤ d ≤ n');
  const pool = Array.from({ length: n }, (_, i) => i);
  for (let j = 0; j < d; j++) {
    const r = j + randomIndex(n - j, random);
    [pool[j], pool[r]] = [pool[r], pool[j]];
  }
  return new Set(pool.slice(0, d));
}

export async function setup(n: number, d: number, mode: Mode, random: RandomBytes): Promise<Setup> {
  const blocks = await testBlocks(n);
  const { alpha, prfKey } = keygen(random);
  const prfCache = await prfAll(prfKey, n);
  const tags = blocks.map((m, i) => sigmaOf(alpha, m, prfCache[i]));
  const stored: StoredFile = { n, blocks, tags };
  const state: ClientState = { alpha, prfKey, n, k: n, p: P, fileBytes: n * 15, points: blocks.map((_, i) => i + 1), fileId: toHex(random(8)) };
  const corrupted = pickBlocks(n, d, random);
  const server = new StorageServer(stored, { kind: mode, blocks: corrupted });
  return { state, stored, prfCache, corrupted, server };
}

export interface ExperimentRequest {
  readonly n: number;
  readonly d: number;
  readonly c: number;
  readonly audits: number;
  readonly mode: Mode;
  readonly budgetMs: number;
}

export interface ExperimentResult extends ExperimentRequest {
  readonly completed: boolean;
  readonly corrupted: number[];
  readonly alpha: string;
  readonly prfKey: string;
  readonly records: AuditRecord[];
  readonly first?: { readonly challenge: WireChallengeItem[]; readonly response: ServerResponse };
}

export async function runExperiment(req: ExperimentRequest, random: RandomBytes, now: () => number, onProgress?: (done: number) => void): Promise<ExperimentResult> {
  const start = now();
  const s = await setup(req.n, req.d, req.mode, random);
  const out = await runAudits({
    state: s.state,
    server: s.server,
    corrupted: s.corrupted,
    c: req.c,
    audits: req.audits,
    random,
    prfCache: s.prfCache,
    shouldStop: () => now() - start > req.budgetMs,
    onProgress,
  });
  return {
    ...req,
    completed: out.completed,
    corrupted: [...s.corrupted].sort((a, b) => a - b),
    alpha: hex32(s.state.alpha),
    prfKey: toHex(s.state.prfKey),
    records: out.records,
    first: out.first,
  };
}
