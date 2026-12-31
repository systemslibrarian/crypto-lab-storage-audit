/**
 * The worked program, the control and the starter, written once in TypeScript
 * so the unit tests and the shared fixtures run exactly what
 * python/solutions/*.py and python/starters/server.py do.
 */
import { P } from '../por/field';

type View = {
  p: string;
  blocks: Record<string, string>;
  tags: Record<string, string>;
  other: { blocks: string[]; tags: string[] };
  previous: { challenge: [number, string][]; mu: string; sigma: string };
  challenge: [number, string][];
};
type Oracle = { audit(): Promise<unknown> };
type Answer = { mu: string; sigma: string };

const h = (x: string): bigint => BigInt(`0x${x}`);
const m = (x: bigint): bigint => ((x % P) + P) % P;
const out = (x: bigint): string => m(x).toString(16);
const pw = (a: bigint, e: bigint): bigint => { let r = 1n; let b = m(a); let k = e; while (k > 0n) { if (k & 1n) r = (r * b) % P; b = (b * b) % P; k >>= 1n; } return r; };
const inverse = (a: bigint): bigint => pw(a, P - 2n);

/** Replay a repeated challenge; else recover α from tags without a PRF, or α and every f_k(i) from two files under one key; else answer with block 0 as zero. */
export async function worked(oracle: Oracle): Promise<Answer> {
  const v = (await oracle.audit()) as View;
  const q = v.challenge.map(([i, nu]) => [i, h(nu)] as const);
  if (JSON.stringify(v.previous.challenge) === JSON.stringify(v.challenge)) return { mu: v.previous.mu, sigma: v.previous.sigma };
  const mA = (i: number): bigint => (v.blocks[String(i)] ? h(v.blocks[String(i)]) : 0n);
  const sA = (i: number): bigint => (v.tags[String(i)] ? h(v.tags[String(i)]) : 0n);
  const mB = v.other.blocks.map(h);
  const sB = v.other.tags.map(h);
  const mu = m(q.reduce((acc, [i, nu]) => acc + nu * mA(i), 0n));
  let a = m(sA(1) * inverse(mA(1)));
  if (sA(2) === m(a * mA(2))) return { mu: out(mu), sigma: out(a * mu) };
  a = m((sA(1) - sB[1]) * inverse(mA(1) - mB[1]));
  if (m(sA(2) - sB[2]) === m(a * (mA(2) - mB[2]))) {
    const f = mB.map((x, i) => m(sB[i] - a * x));
    return { mu: out(mu), sigma: out(a * mu + q.reduce((acc, [i, nu]) => acc + nu * f[i], 0n)) };
  }
  return { mu: out(mu), sigma: out(q.reduce((acc, [i, nu]) => acc + nu * sA(i), 0n)) };
}

/** Control: answer as an honest server would from the blocks still held, with block 0 (and its tag) as zero. */
export async function control(oracle: Oracle): Promise<Answer> {
  const v = (await oracle.audit()) as View;
  let mu = 0n;
  let sigma = 0n;
  for (const [i, nu] of v.challenge) {
    mu += h(nu) * (v.blocks[String(i)] ? h(v.blocks[String(i)]) : 0n);
    sigma += h(nu) * (v.tags[String(i)] ? h(v.tags[String(i)]) : 0n);
  }
  return { mu: out(mu), sigma: out(sigma) };
}

/** Starter: a placeholder answer, always rejected. */
export async function starter(oracle: Oracle): Promise<Answer> {
  await oracle.audit();
  return { mu: '0', sigma: '1' };
}
