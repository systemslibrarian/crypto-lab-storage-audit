/**
 * Deterministic correctness and source KATs for the proof of retrievability.
 * Expected values come from the brief's acceptance checks (written down from a
 * separate Python computation and reproduced again here with node:crypto), from
 * Shacham–Waters §3.2, from Ateniese et al. §5.1, or from hand computation —
 * never from this code's own output.
 */
import { createHash, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { bytesToBig, hex32, inv, mod, mul, P, parseElement } from './field';
import { prf } from './prf';
import { rsDecode, rsEncode } from './rs';
import { blocksToBytes, bytesToBlocks, encodeFile, tagAll, tagBlock } from './tag';
import { challengeProblem, ChallengeError, DISTINCT_MESSAGE, MALFORMED_MESSAGE, PrivateVerifier, RANGE_MESSAGE, sampleChallenge, SIZE_MESSAGE, toWire, type Challenge } from './audit';
import { keygen, type ClientState } from './params';
import { StorageServer } from '../server/sim';
import { approxDetection, cancellingWeight, cancelProbability, exactDetection, hitsHead, pdpBounds, rejectionGap, runAudits, smallestC, testBlocks } from '../stats/trials';
import { setup } from '../stats/experiment';
import { seededBytes } from '../testing/seeded';

// ── The brief's conventions, rebuilt here with node:crypto ──────────────────
const KEY = Buffer.from('storage-audit-prf-key', 'ascii');
const ALPHA = BigInt(`0x${createHash('sha256').update('alpha').digest('hex')}`) % P;
const fNode = (i: number, key: Buffer = KEY): bigint => {
  const msg = Buffer.alloc(4);
  msg.writeUInt32BE(i);
  return BigInt(`0x${createHmac('sha256', key).update(msg).digest('hex')}`) % P;
};
const mNode = (i: number): bigint => BigInt(`0x${createHash('sha256').update(`block${i}`).digest('hex').slice(0, 30)}`);
const kat = async (): Promise<{ state: ClientState; blocks: bigint[]; tags: bigint[] }> => {
  const blocks = Array.from({ length: 8 }, (_, i) => mNode(i));
  const prfKey = new Uint8Array(KEY);
  const tags = await tagAll(ALPHA, prfKey, blocks);
  const state: ClientState = { alpha: ALPHA, prfKey, n: 8, k: 8, p: P, fileBytes: 120, points: blocks.map((_, i) => i + 1), fileId: 'kat' };
  return { state, blocks, tags };
};
const Q_B: Challenge = [{ i: 1, nu: 3n }, { i: 4, nu: 7n }, { i: 6, nu: 11n }];

describe('Z_p and the PRF', () => {
  it('p = 2^127 − 1; inverses; strict parsing of field elements', () => {
    expect(P).toBe(170141183460469231731687303715884105727n);
    for (const a of [1n, 2n, 3n, P - 1n, 0x75bee643bd33f91779b44631ab5812d3n]) expect(mul(a, inv(a))).toBe(1n);
    expect(() => inv(0n)).toThrow();
    expect(parseElement('0')).toBe(0n);
    expect(parseElement(hex32(P - 1n))).toBe(P - 1n);
    for (const bad of [hex32(P), 'ffffffffffffffffffffffffffffffff', 'A', '-1', '', '0x1', '1'.repeat(33), 5, null]) expect(parseElement(bad), String(bad)).toBeNull();
  });

  it('f_k(i) is HMAC-SHA-256(k, i as uint32 big-endian) mod p, against node:crypto', async () => {
    const key = new Uint8Array(KEY);
    for (const i of [0, 1, 7, 255, 256, 65_536, 2 ** 24 + 5, 2 ** 32 - 1]) expect(await prf(key, i), String(i)).toBe(fNode(i));
    await expect(prf(key, 2 ** 32)).rejects.toThrow();
  });

  it('α in the brief: SHA-256("alpha") mod p = 0x75bee643bd33f91779b44631ab5812d3', () => {
    expect(hex32(ALPHA)).toBe('75bee643bd33f91779b44631ab5812d3');
  });
});

describe('Shacham–Waters private scheme (brief checks A–C)', () => {
  it('KAT A: m_0 = 0x3da2892d37823d9298e1d5011d7dcf and σ_0 = α·m_0 + f_k(0) = 0x20e95a8834625d2115045c222a45b27e', async () => {
    const { blocks, tags } = await kat();
    expect(blocks[0]).toBe(0x3da2892d37823d9298e1d5011d7dcfn);
    expect(tags[0]).toBe(0x20e95a8834625d2115045c222a45b27en);
    // Every tag, rebuilt from the definition with node:crypto's HMAC.
    tags.forEach((s, i) => expect(s).toBe(mod(ALPHA * blocks[i] + fNode(i))));
    expect(await tagBlock(ALPHA, new Uint8Array(KEY), 5, blocks[5])).toBe(tags[5]);
  });

  it('KAT B: challenge {(1,3),(4,7),(6,11)} gives μ = 0x8f1e…319a and σ = 0x2a4d…16fb, and verification holds', async () => {
    const { state, blocks, tags } = await kat();
    const server = new StorageServer({ n: 8, blocks, tags });
    const r = server.respond(toWire(Q_B));
    expect(r).toEqual({ mu: '08f1e557731a74dcd68d9d7590e6319a', sigma: '2a4d0e80942bb2dd7c44f4c0381616fb' });
    const v = await new PrivateVerifier(state).verify(Q_B, r);
    expect(v.accepted).toBe(true);
    expect(v.rows.map((x) => `${x.key}:${x.ok}`)).toEqual(['challenge:true', 'parse:true', 'equation:true']);
    // The two sides, from the definition: α·μ + Σ ν_i f_k(i).
    expect(v.rhs).toBe(mod(ALPHA * 0x8f1e557731a74dcd68d9d7590e6319an + 3n * fNode(1) + 7n * fNode(4) + 11n * fNode(6)));
  });

  it('check C: altering a challenged block by +1 fails verification; altering an unchallenged block does not', async () => {
    const { state, blocks, tags } = await kat();
    const verifier = new PrivateVerifier(state);
    for (const i of [1, 4, 6]) {
      const r = new StorageServer({ n: 8, blocks, tags }, { kind: 'alter', blocks: new Set([i]) }).respond(toWire(Q_B));
      const v = await verifier.verify(Q_B, r);
      expect(v.accepted, `block ${i}`).toBe(false);
      expect(v.rows.find((x) => x.key === 'equation')?.ok).toBe(false);
    }
    for (const i of [0, 2, 3, 5, 7]) {
      const r = new StorageServer({ n: 8, blocks, tags }, { kind: 'alter', blocks: new Set([i]) }).respond(toWire(Q_B));
      expect((await verifier.verify(Q_B, r)).accepted, `block ${i}`).toBe(true);
    }
  });

  it('a forged σ — the right μ with σ + 1, or a tag computed without f_k — is rejected', async () => {
    const { state, blocks, tags } = await kat();
    const verifier = new PrivateVerifier(state);
    const honest = new StorageServer({ n: 8, blocks, tags }).respond(toWire(Q_B));
    const plus = hex32(mod(BigInt(`0x${honest.sigma}`) + 1n));
    expect((await verifier.verify(Q_B, { mu: honest.mu, sigma: plus })).accepted).toBe(false);
    const noPrf = blocks.map((m) => mul(ALPHA, m));
    const r = new StorageServer({ n: 8, blocks, tags: noPrf }).respond(toWire(Q_B));
    expect((await verifier.verify(Q_B, r)).accepted).toBe(false);
  });
});

describe('fail-closed edges (brief EDGE CASES, invariant 2)', () => {
  it('FAIL-CLOSED: challenge size 0 is refused', () => {
    expect(() => sampleChallenge(8, 0)).toThrow(ChallengeError);
    expect(() => sampleChallenge(8, 0)).toThrow(SIZE_MESSAGE);
    expect(challengeProblem([], 8)).toBe(SIZE_MESSAGE);
    expect(() => sampleChallenge(8, 9)).toThrow('at most n = 8');
  });

  it('FAIL-CLOSED: an index out of range is refused before anything is sent', async () => {
    const { state, blocks, tags } = await kat();
    for (const i of [-1, 8, 1.5, Number.NaN]) expect(challengeProblem([{ i, nu: 1n }], 8), String(i)).toBe(RANGE_MESSAGE);
    expect(challengeProblem([{ i: 2, nu: 1n }, { i: 2, nu: 5n }], 8)).toBe(DISTINCT_MESSAGE);
    expect(challengeProblem([{ i: 2, nu: 0n }], 8)).not.toBeNull();
    const server = new StorageServer({ n: 8, blocks, tags });
    const spy = vi.spyOn(server, 'respond');
    const v = await new PrivateVerifier(state).verify([{ i: 8, nu: 1n }], { mu: '0', sigma: '0' });
    expect(v.accepted).toBe(false);
    expect(v.reason).toBe(RANGE_MESSAGE);
    expect(v.rows).toHaveLength(1);
    expect(spy).not.toHaveBeenCalled();
  });

  it('FAIL-CLOSED: μ or σ outside Z_p is rejected as malformed', async () => {
    const { state, blocks, tags } = await kat();
    const verifier = new PrivateVerifier(state);
    const r = new StorageServer({ n: 8, blocks, tags }, { kind: 'malformed' }).respond(toWire(Q_B));
    expect(r.mu).toBe(hex32(P));
    for (const bad of [r, { mu: '0', sigma: hex32(P) }, { mu: '1', sigma: 'zz' }, { mu: 1, sigma: '1' }, { mu: '1' } as never, null as never]) {
      const v = await verifier.verify(Q_B, bad);
      expect(v.accepted).toBe(false);
      expect(v.reason).toBe(MALFORMED_MESSAGE);
      expect(v.rows.find((x) => x.key === 'parse')?.ok).toBe(false);
    }
  });

  it('FAIL-CLOSED: with every block dropped the audit fails', async () => {
    const { state, blocks, tags } = await kat();
    const server = new StorageServer({ n: 8, blocks, tags }, { kind: 'drop', blocks: new Set([0, 1, 2, 3, 4, 5, 6, 7]) });
    expect([0, 1, 2, 3, 4, 5, 6, 7].map((i) => server.block(i))).toEqual(new Array(8).fill(null));
    for (let c = 1; c <= 8; c++) {
      const q = sampleChallenge(8, c, seededBytes(c));
      expect((await new PrivateVerifier(state).verify(q, server.respond(toWire(q)))).accepted).toBe(false);
    }
  });

  it('FAIL-CLOSED: the server refuses a malformed challenge', async () => {
    const { blocks, tags } = await kat();
    const server = new StorageServer({ n: 8, blocks, tags });
    for (const bad of [null, {}, [{ i: 8, nu: '1' }], [{ i: 0, nu: hex32(P) }], [{ i: '0', nu: '1' }]]) expect(() => server.respond(bad)).toThrow('The server refuses');
  });

  it('invariant 2: the server module never sees α or the PRF key', async () => {
    const source = readFileSync(resolve('src/server/sim.ts'), 'utf8');
    const imports = [...source.matchAll(/^import .* from '([^']+)';$/gm)].map((m) => m[1]);
    expect(imports).toEqual(['../por/field', '../por/tag']);
    expect(source).toMatch(/^import type \{ StoredFile \} from '\.\.\/por\/tag';$/m);
    expect(source).not.toMatch(/alpha|prfKey|prf\(|keygen/);
    const enc = await encodeFile(new TextEncoder().encode('a short file for the boundary test'), seededBytes(9));
    expect(Object.keys(enc.stored).sort()).toEqual(['blocks', 'n', 'tags']);
    const server = new StorageServer(enc.stored);
    const json = JSON.stringify(server, (_, v) => (typeof v === 'bigint' ? hex32(v) : v));
    expect(json).not.toContain(hex32(enc.state.alpha));
    expect(json).not.toContain(Buffer.from(enc.state.prfKey).toString('hex'));
  });
});

describe('Reed–Solomon erasure code (FACT 1a, check D2)', () => {
  it('hand KAT: data (5, 7) is the line f(x) = 2x + 3; coded (5, 7, 9, 11)', () => {
    expect(rsEncode([5n, 7n], 4)).toEqual([5n, 7n, 9n, 11n]);
    // Through (1, 1), (2, 4), (3, 9): f(x) = x², so f(4) = 16, f(5) = 25, f(6) = 36.
    expect(rsEncode([1n, 4n, 9n], 6)).toEqual([1n, 4n, 9n, 16n, 25n, 36n]);
  });

  it('parity agrees with an independent Vandermonde solve; any k of 2k blocks rebuild the data; k − 1 do not', () => {
    const data = Array.from({ length: 6 }, (_, i) => mod(BigInt(`0x${createHash('sha256').update(`rs${i}`).digest('hex')}`)));
    const coded = rsEncode(data, 12);
    // Independent route: solve V·a = data for the coefficients by Gaussian elimination mod p, then evaluate.
    const k = data.length;
    const m = data.map((y, r) => [...Array.from({ length: k }, (_, c) => mod(BigInt(r + 1) ** BigInt(c))), y]);
    for (let col = 0; col < k; col++) {
      const piv = m.findIndex((row, r) => r >= col && row[col] !== 0n);
      [m[col], m[piv]] = [m[piv], m[col]];
      const iv = inv(m[col][col]);
      m[col] = m[col].map((v) => mul(v, iv));
      for (let r = 0; r < k; r++) if (r !== col && m[r][col] !== 0n) { const f = m[r][col]; m[r] = m[r].map((v, j) => mod(v - f * m[col][j])); }
    }
    const coeff = m.map((row) => row[k]);
    const evalAt = (x: bigint): bigint => coeff.reduceRight((acc, a) => mod(acc * x + a), 0n);
    coded.forEach((y, i) => expect(y).toBe(evalAt(BigInt(i + 1))));
    for (const keep of [[0, 1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11], [1, 3, 5, 7, 9, 11], [0, 11, 2, 9, 4, 7]]) {
      const r = rsDecode(new Map(keep.map((i) => [i, coded[i]])), 6);
      expect(r.ok && r.data, keep.join()).toEqual(data);
    }
    const r = rsDecode(new Map([0, 2, 4, 6, 8].map((i) => [i, coded[i]])), 6);
    expect(r).toEqual({ ok: false, have: 5, need: 6 });
    // A survivor off the polynomial is noticed when there are more than k.
    const bad = new Map(coded.map((y, i) => [i, i === 11 ? y + 1n : y]));
    const d = rsDecode(bad, 6);
    expect(d.ok && d.consistent).toBe(false);
  });

  it('D2: a rate-1/2 coded file is rebuilt from a named half of its blocks; with more than half missing the rebuild fails', async () => {
    const text = 'Meet at the north reading room at noon. Bring the ledger and the spare key.';
    const bytes = new TextEncoder().encode(text);
    const enc = await encodeFile(bytes, seededBytes(4));
    expect(enc.state.k).toBe(Math.ceil(bytes.length / 15));
    expect(enc.state.n).toBe(2 * enc.state.k);
    expect(enc.stored.blocks.slice(0, enc.state.k)).toEqual(bytesToBlocks(bytes)); // systematic
    const lost = new Set(Array.from({ length: enc.state.k }, (_, j) => 2 * j)); // every even-numbered block: exactly half
    const kept = new Map(enc.stored.blocks.flatMap((m, i) => (lost.has(i) ? [] : [[i, m] as [number, bigint]])));
    const r = rsDecode(kept, enc.state.k);
    expect(r.ok).toBe(true);
    if (r.ok) expect(new TextDecoder().decode(blocksToBytes(r.data, enc.state.fileBytes)!)).toBe(text);
    kept.delete(1);
    expect(rsDecode(kept, enc.state.k)).toEqual({ ok: false, have: enc.state.k - 1, need: enc.state.k });
  });

  it('bytes ↔ blocks: 15-byte big-endian blocks, zero padding, strict undo', () => {
    const b = Uint8Array.from({ length: 31 }, (_, i) => i + 1);
    const blocks = bytesToBlocks(b);
    expect(blocks).toHaveLength(3);
    expect(blocks[0]).toBe(bytesToBig(b.subarray(0, 15)));
    expect(blocks[2]).toBe(31n << 112n);
    expect(blocksToBytes(blocks, 31)).toEqual(b);
    expect(blocksToBytes([1n << 120n], 15)).toBeNull();
    expect(blocksToBytes(blocks, 30)).toBeNull();
    expect(() => bytesToBlocks(new Uint8Array(0))).toThrow('empty');
  });
});

describe('detection probability (Ateniese et al. §5.1, check D)', () => {
  // Independent route: exact binomials with BigInt.
  const C = (n: number, k: number): bigint => { let r = 1n; for (let i = 0; i < k; i++) r = (r * BigInt(n - i)) / BigInt(i + 1); return r; };
  const exactBig = (n: number, d: number, c: number): number => 1 - Number((C(n - d, c) * 10n ** 18n) / C(n, c)) / 1e18;

  it('D: n = 1,000, d = 10, c = 300 → exact 0.97230 (approximation 0.95096); n = 1,000, d = 1, c = 10 → exactly 0.01', () => {
    expect(exactDetection(1000, 10, 300)).toBeCloseTo(0.9722961746260841, 12);
    expect(exactDetection(1000, 10, 300).toFixed(5)).toBe('0.97230');
    expect(approxDetection(1000, 10, 300).toFixed(5)).toBe('0.95096');
    expect(exactDetection(1000, 1, 10)).toBeCloseTo(0.01, 14);
    for (const [n, d, c] of [[1000, 10, 300], [1000, 1, 10], [100, 7, 20], [10_000, 100, 460]]) expect(exactDetection(n, d, c)).toBeCloseTo(exactBig(n, d, c), 12);
    expect(exactDetection(10, 6, 5)).toBe(1);
    expect(exactDetection(10, 0, 5)).toBe(0);
  });

  it('Ateniese et al.: with 1% of 10,000 blocks gone, 460 challenged blocks detect with at least 99% and 300 with at least 95%; the bounds bracket the exact value', () => {
    expect(exactDetection(10_000, 100, 460)).toBeGreaterThanOrEqual(0.99);
    expect(exactDetection(10_000, 100, 300)).toBeGreaterThanOrEqual(0.95);
    // The exact minimum is smaller than the paper's sufficient figures (docs/accuracy-findings.md).
    expect(smallestC(10_000, 100, 0.99)).toBe(448);
    expect(smallestC(10_000, 100, 0.95)).toBe(294);
    for (const [n, d, c] of [[1000, 10, 300], [10_000, 100, 460], [100, 7, 20], [50, 1, 50]]) {
      const { lo, hi } = pdpBounds(n, d, c);
      const e = exactDetection(n, d, c);
      expect(lo).toBeLessThanOrEqual(e + 1e-15);
      expect(e).toBeLessThanOrEqual(hi + 1e-15);
      expect(lo).toBeCloseTo(approxDetection(n, d, c), 13);
    }
  });

  it('property: in every audit of a seeded run, a miss was accepted and a hit was rejected (an observation of this run, not a theorem: see review S1)', async () => {
    for (const mode of ['drop', 'alter'] as const) {
      const s = await setup(200, 6, mode, seededBytes(mode.length));
      expect(s.corrupted.size).toBe(6);
      const out = await runAudits({ state: s.state, server: s.server, corrupted: s.corrupted, c: 20, audits: 60, random: seededBytes(11), prfCache: s.prfCache });
      expect(out.completed).toBe(true);
      expect(out.records).toHaveLength(60);
      for (const r of out.records) expect(r.accepted).toBe(r.hits === 0);
      expect(out.first?.challenge).toHaveLength(20);
    }
  });

  it('the run stops, incomplete, when its budget is spent', async () => {
    const s = await setup(50, 1, 'drop', seededBytes(2));
    let calls = 0;
    const out = await runAudits({ state: s.state, server: s.server, corrupted: s.corrupted, c: 5, audits: 100, random: seededBytes(3), shouldStop: () => ++calls > 10 });
    expect(out.completed).toBe(false);
    expect(out.records).toHaveLength(10);
  });

  it('the test file follows the brief: block i = first 15 bytes of SHA-256("block" ‖ i)', async () => {
    expect(await testBlocks(8)).toEqual(Array.from({ length: 8 }, (_, i) => mNode(i)));
  });
});

describe('review S1 (2026-12-31): a hit is not a guaranteed rejection — each statement is a named test', () => {
  it('S1 cancellation, altering server: two altered blocks challenged with weights ν and p − ν verify, every check green', async () => {
    const { state, blocks, tags } = await kat();
    const verifier = new PrivateVerifier(state);
    const server = new StorageServer({ n: 8, blocks, tags }, { kind: 'alter', blocks: new Set([1, 4]) });
    // By hand: μ′ = μ + ν·1 + (p − ν)·1 = μ (mod p), σ′ = σ, so the honest equation holds.
    const q: Challenge = [{ i: 1, nu: 12345n }, { i: 4, nu: P - 12345n }, { i: 6, nu: 11n }];
    expect(cancellingWeight('alter', 12345n, 0n, 1n)).toBe(P - 12345n);
    const r = await verifier.verify(q, server.respond(toWire(q)));
    expect(r.accepted).toBe(true);
    expect(r.rows.map((x) => `${x.key}:${x.ok}`)).toEqual(['challenge:true', 'parse:true', 'equation:true']);
    // The control: the same two hits with weights that do not sum to 0 are rejected.
    const q2: Challenge = [{ i: 1, nu: 12345n }, { i: 4, nu: P - 12344n }, { i: 6, nu: 11n }];
    expect((await verifier.verify(q2, server.respond(toWire(q2)))).accepted).toBe(false);
  });

  it('S1 cancellation, dropping server: two dropped blocks challenged with ν_b = −ν_a·f_k(a)/f_k(b) verify', async () => {
    const { state, blocks, tags } = await kat();
    const verifier = new PrivateVerifier(state);
    const server = new StorageServer({ n: 8, blocks, tags }, { kind: 'drop', blocks: new Set([2, 5]) });
    const fa = fNode(2);
    const fb = fNode(5);
    const nuB = cancellingWeight('drop', 7n, fa, fb);
    // Independent check of the weight with node-side arithmetic: 7·f(2) + ν_b·f(5) ≡ 0.
    expect(mod(7n * fa + nuB * fb)).toBe(0n);
    const q: Challenge = [{ i: 2, nu: 7n }, { i: 5, nu: nuB }, { i: 0, nu: 3n }];
    expect((await verifier.verify(q, server.respond(toWire(q)))).accepted).toBe(true);
    const q2: Challenge = [{ i: 2, nu: 7n }, { i: 5, nu: mod(nuB + 1n) }, { i: 0, nu: 3n }];
    expect((await verifier.verify(q2, server.respond(toWire(q2)))).accepted).toBe(false);
  });

  it('S1 one hit is always rejected: a single altered block cannot cancel, whatever its non-zero weight', async () => {
    const { state, blocks, tags } = await kat();
    const verifier = new PrivateVerifier(state);
    const server = new StorageServer({ n: 8, blocks, tags }, { kind: 'alter', blocks: new Set([3]) });
    for (const nu of [1n, 2n, 12345n, P - 1n, P - 2n, 1n << 100n]) {
      const q: Challenge = [{ i: 3, nu }, { i: 0, nu: 5n }];
      expect((await verifier.verify(q, server.respond(toWire(q)))).accepted, `ν = ${nu}`).toBe(false);
    }
  });

  it('S1 a_h, the chance that h uniform non-zero weights sum to 0, matches brute force for q = 5, 7, 11 and h = 1…4; a_2 = 1/(p − 1) for p = 2^127 − 1', () => {
    // Brute force: count every h-tuple of non-zero residues — a separate route from the closed form.
    const brute = (q: number, h: number): [number, number] => {
      let good = 0, total = 0;
      const rec = (left: number, sum: number): void => {
        if (left === 0) { total++; if (sum % q === 0) good++; return; }
        for (let v = 1; v < q; v++) rec(left - 1, sum + v);
      };
      rec(h, 0);
      return [good, total];
    };
    for (const q of [5, 7, 11]) for (const h of [1, 2, 3, 4]) {
      const { num, den } = cancelProbability(h, BigInt(q));
      const [good, total] = brute(q, h);
      expect(num * BigInt(total), `q = ${q}, h = ${h}`).toBe(BigInt(good) * den);
    }
    // Hand values (Python, docs/review-2026-12-31.md): q = 7 gives 0, 1/6, 5/36, 31/216.
    const a = cancelProbability(2, P);
    expect(a.num * (P - 1n)).toBe(a.den);
    expect(cancelProbability(1, P).num).toBe(0n);
    for (const h of [2, 3, 4, 5, 6]) { const { num, den } = cancelProbability(h, P); expect(num * (P - 1n) <= den, `h = ${h}`).toBe(true); }
  });

  it('S1 rejection = hit − ε: n = 1,000, d = 10, c = 300 gives P(h ≥ 2) = 0.852019074595 and ε ≤ 5.0077 × 10⁻³⁹ (separate Python script, exact rationals)', () => {
    const head = hitsHead(1000, 10, 300);
    expect(head.one).toBeCloseTo(0.120277100031, 11);
    expect(head.atLeastTwo).toBeCloseTo(0.852019074595, 11);
    const g = rejectionGap(1000, 10, 300, P);
    expect(g.hit.toFixed(5)).toBe('0.97230');
    expect(g.epsMax / 5.007718e-39).toBeCloseTo(1, 5);
    // One bad block: two hits are impossible, so rejection equals the hit probability exactly.
    expect(rejectionGap(1000, 1, 10, P).epsMax).toBe(0);
    expect(hitsHead(1000, 1, 10).one).toBeCloseTo(0.01, 14);
    expect(rejectionGap(1000, 0, 10, P)).toMatchObject({ hit: 0, epsMax: 0 });
    // c = 1: one block, P(h = 1) = d/n.
    expect(hitsHead(100, 7, 1)).toMatchObject({ one: 0.07, atLeastTwo: 0 });
  });
});

describe('challenges and keys draw on crypto.getRandomValues (batch requirement 3)', () => {
  it('the default challenge source is crypto.getRandomValues; fresh challenges differ; a seeded source repeats', () => {
    const spy = vi.spyOn(crypto, 'getRandomValues');
    const a = sampleChallenge(1000, 10);
    const b = sampleChallenge(1000, 10);
    expect(spy).toHaveBeenCalled();
    spy.mockRestore();
    expect(toWire(a)).not.toEqual(toWire(b));
    expect(new Set(a.map((x) => x.i)).size).toBe(10);
    for (const { i, nu } of a) {
      expect(i >= 0 && i < 1000).toBe(true);
      expect(nu > 0n && nu < P).toBe(true);
    }
    expect(toWire(sampleChallenge(1000, 10, seededBytes(5)))).toEqual(toWire(sampleChallenge(1000, 10, seededBytes(5))));
    const spyKeys = vi.spyOn(crypto, 'getRandomValues');
    const k1 = keygen();
    expect(spyKeys).toHaveBeenCalled();
    spyKeys.mockRestore();
    expect(k1.prfKey).toHaveLength(32);
    expect(k1.alpha > 0n && k1.alpha < P).toBe(true);
  });

  it('a full challenge of all n blocks names each block exactly once', () => {
    const q = sampleChallenge(16, 16, seededBytes(8));
    expect(q.map((x) => x.i).sort((a, b) => a - b)).toEqual(Array.from({ length: 16 }, (_, i) => i));
  });
});
