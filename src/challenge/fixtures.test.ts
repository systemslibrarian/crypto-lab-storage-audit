/**
 * Shared browser/Python fixtures: games the page drew from fixed bytes, the
 * view oracle.audit() returned, and what the worked program and the control
 * answered and whether the page's verifier accepted. The Python kit rebuilds
 * each view from the same bytes with its own code, replays the programs and
 * must reach the same answers and the same verdicts.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXERCISES, GAME_BYTES, createPorGame, type ExerciseId } from './por-game';
import { control, worked } from './strategies';
import { hex32, toHex } from '../por/field';
import { prf } from '../por/prf';

const FILE = resolve('python/fixtures/cases.json');

async function record(id: ExerciseId, strategy: typeof worked, bytes: Uint8Array) {
  const game = await createPorGame(id, { randomBytes: () => bytes });
  let view: unknown;
  const oracle = { audit: async () => (view = await game.oracles.audit([])) };
  const answer = await strategy(oracle);
  return { view, answer, won: (await game.finish(answer)).won };
}

describe('shared browser/Python fixtures', () => {
  it('cases.json: games drawn from fixed bytes, the view each program saw, its answer and the verdict', async () => {
    const key = new TextEncoder().encode('storage-audit-prf-key');
    const prfVectors = await Promise.all([0, 1, 255, 256, 65_537].map(async (i) => ({ i, f: hex32(await prf(key, i)) })));
    if (process.env.WRITE_FIXTURES) {
      const cases = [];
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        for (const s of [1, 2]) {
          const bytes = Uint8Array.from({ length: GAME_BYTES }, (_, i) => (s * 101 + i * 29 + id.length * 7 + ((i * i) >> 3)) & 255);
          const w = await record(id, worked, bytes);
          const c = await record(id, control, bytes);
          cases.push({ exercise: id, bytes: toHex(bytes), view: w.view, worked: { answer: w.answer, won: w.won }, control: { answer: c.answer, won: c.won } });
        }
      }
      writeFileSync(FILE, `${JSON.stringify({ prfKey: 'storage-audit-prf-key', prf: prfVectors, cases }, null, 1)}\n`);
    }
    const data = JSON.parse(readFileSync(FILE, 'utf8')) as { prf: typeof prfVectors; cases: { exercise: ExerciseId; bytes: string; view: unknown; worked: { answer: unknown; won: boolean }; control: { answer: unknown; won: boolean } }[] };
    expect(data.prf).toEqual(prfVectors);
    expect(data.cases).toHaveLength(8);
    for (const c of data.cases) {
      const bytes = Uint8Array.from(c.bytes.match(/../g)!, (x) => parseInt(x, 16));
      // The page draws the same game from the same bytes today.
      const again = await record(c.exercise, worked, bytes);
      expect(again.view, c.exercise).toEqual(c.view);
      expect(again.answer).toEqual(c.worked.answer);
      expect(again.won).toBe(c.worked.won);
      expect((await record(c.exercise, control, bytes)).won).toBe(c.control.won);
    }
    expect(data.cases.map((c) => c.worked.won)).toEqual([true, true, true, true, true, true, false, false]);
    expect(data.cases.map((c) => c.control.won)).toEqual([true, true, false, false, false, false, false, false]);
  });
});
