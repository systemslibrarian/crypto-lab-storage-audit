import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { AUDIT_MESSAGE, BLOCKS, CLOSED_MESSAGE, EXERCISES, FIRST_MESSAGE, GAME_BYTES, LAYOUT, RETURN_MESSAGE, challengeOf, createPorGame, elementOf, gameFrom, type ExerciseId } from './por-game';
import { control, starter, worked } from './strategies';
import { hex32, P } from '../por/field';

const fixed = (seed: number) => ({ randomBytes: (n: number) => Uint8Array.from({ length: n }, (_, i) => (seed * 37 + i * 11) & 255) });
async function play(id: ExerciseId, strategy: typeof worked, seed: number): Promise<boolean> {
  const game = await createPorGame(id, fixed(seed));
  return (await game.finish(await strategy(game.oracles as never))).won;
}
const ids = Object.keys(EXERCISES) as ExerciseId[];

describe('The storage-audit Challenge', () => {
  it('the worked program wins exactly as predicted: no-prf 1, reused-key 1, replayed-challenge 1, sw-private 0', async () => {
    const expected: Record<ExerciseId, boolean> = { 'no-prf': true, 'reused-key': true, 'replayed-challenge': true, 'sw-private': false };
    for (const id of ids) for (const seed of [1, 2, 3]) expect(await play(id, worked, seed), `${id} ${seed}`).toBe(expected[id]);
  });

  it('the control — answer with block 0 as zero — wins only where tags carry no PRF; the starter never wins', async () => {
    const expected: Record<ExerciseId, boolean> = { 'no-prf': true, 'reused-key': false, 'replayed-challenge': false, 'sw-private': false };
    for (const id of ids) {
      expect(await play(id, control, 4), id).toBe(expected[id]);
      expect(await play(id, starter, 4), id).toBe(false);
    }
  });

  it('the view: blocks 1–15 of the audited file without block 0, a whole second file, the previous exchange, and a challenge that names block 0', async () => {
    const bytes = fixed(5).randomBytes(GAME_BYTES);
    for (const id of ids) {
      const game = await createPorGame(id, fixed(5));
      const v = (await game.oracles.audit(undefined)) as Record<string, any>;
      expect(v.p).toBe(hex32(P));
      expect(v.lost).toBe(0);
      expect(Object.keys(v.blocks)).toEqual(Array.from({ length: 15 }, (_, i) => String(i + 1)));
      expect(Object.keys(v.tags)).toEqual(Object.keys(v.blocks));
      expect(v.other.blocks).toHaveLength(BLOCKS);
      expect(v.challenge).toHaveLength(4);
      expect(v.challenge[0][0]).toBe(0);
      expect(v.previous.challenge[0][0]).toBe(0);
      expect(JSON.stringify(v.previous.challenge) === JSON.stringify(v.challenge)).toBe(id === 'replayed-challenge');
      // The tags follow the exercise's rule; f_k from node:crypto's HMAC (uint32 big-endian input, mod p).
      const g = await gameFrom(id, bytes);
      const key = Buffer.from(bytes.subarray(...LAYOUT.keyA));
      const f = (i: number): bigint => { const b = Buffer.alloc(4); b.writeUInt32BE(i); return BigInt(`0x${createHmac('sha256', key).update(b).digest('hex')}`) % P; };
      const alpha = elementOf(bytes.subarray(...LAYOUT.alphaA));
      expect(BigInt(`0x${v.tags['3']}`)).toBe((alpha * g.blocksA[3] + (id === 'no-prf' ? 0n : f(3))) % P);
      const sameKey = (alpha * g.blocksB[3] + f(3)) % P === BigInt(`0x${v.other.tags[3]}`);
      expect(sameKey).toBe(id === 'reused-key');
    }
  });

  it('the challenge is block 0 plus the three blocks with the smallest order bytes, ties by index', () => {
    const order = Uint8Array.from({ length: 15 }, (_, j) => (j === 9 ? 0 : j === 4 ? 1 : j === 13 ? 1 : 200));
    expect(challengeOf(order, new Uint8Array(64)).map((x) => x.i)).toEqual([0, 5, 10, 14]);
    expect(challengeOf(order, new Uint8Array(64)).map((x) => x.nu)).toEqual([1n, 1n, 1n, 1n]);
    expect(elementOf(Uint8Array.from({ length: 16 }, () => 0xff))).toBe(1n); // 2^127 − 1 = p reduces to 0, read as 1
  });

  it('fails closed: audit with arguments or twice, an answer first, a malformed or out-of-range answer, sticky failure, a closed game', async () => {
    for (const bad of [[1], 0, 'x', { a: 1 }]) {
      const g = await createPorGame('sw-private', fixed(1));
      await expect(g.oracles.audit(bad)).rejects.toThrow(AUDIT_MESSAGE);
      await expect(g.oracles.audit([])).rejects.toThrow(AUDIT_MESSAGE);
    }
    const twice = await createPorGame('sw-private', fixed(1));
    await twice.oracles.audit([]);
    await expect(twice.oracles.audit([])).rejects.toThrow(AUDIT_MESSAGE);
    await expect(twice.finish({ mu: '0', sigma: '0' })).rejects.toThrow(AUDIT_MESSAGE);
    const early = await createPorGame('sw-private', fixed(1));
    await expect(early.finish({ mu: '0', sigma: '0' })).rejects.toThrow(FIRST_MESSAGE);
    for (const bad of [{ mu: hex32(P), sigma: '0' }, { mu: '0', sigma: 'F' }, { mu: '0' }, { mu: '0', sigma: '0', x: 1 }, { mu: 0, sigma: 0 }, null, '0', { mu: '1'.repeat(33), sigma: '0' }]) {
      const g = await createPorGame('no-prf', fixed(1));
      await g.oracles.audit([]);
      await expect(g.finish(bad as never), JSON.stringify(bad)).rejects.toThrow(RETURN_MESSAGE);
    }
    const done = await createPorGame('sw-private', fixed(1));
    await done.oracles.audit([]);
    await done.finish({ mu: '0', sigma: '0' });
    await expect(done.oracles.audit([])).rejects.toThrow(CLOSED_MESSAGE);
    await expect(createPorGame('dp' as never, fixed(1))).rejects.toThrow('Unknown construction');
  });

  it(`draws exactly ${GAME_BYTES} random bytes per game in one call, and refuses a bad random source`, async () => {
    let calls = 0;
    await createPorGame('sw-private', { randomBytes: (n) => { calls++; expect(n).toBe(GAME_BYTES); return new Uint8Array(n); } });
    expect(calls).toBe(1);
    expect(GAME_BYTES).toBe(LAYOUT.curNu[1]);
    await expect(createPorGame('sw-private', { randomBytes: () => new Uint8Array(3) })).rejects.toThrow('invalid byte string');
  });
});
