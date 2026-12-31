import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createPorGame, EXERCISES, type ExerciseId, type PorAnswer } from './challenge/por-game';
import { withReading } from './reading';

export const PYTHON_WORKED = `def forge(oracle) -> dict:
    v = oracle.audit()
    p = int(v["p"], 16)
    q = [(i, int(nu, 16)) for i, nu in v["challenge"]]
    # A challenge the client used before: replay the answer given back then.
    if v["previous"]["challenge"] == v["challenge"]:
        return {"mu": v["previous"]["mu"], "sigma": v["previous"]["sigma"]}
    m = {int(i): int(x, 16) for i, x in v["blocks"].items()}  # block 0 is gone
    s = {int(i): int(x, 16) for i, x in v["tags"].items()}
    mb = [int(x, 16) for x in v["other"]["blocks"]]
    sb = [int(x, 16) for x in v["other"]["tags"]]
    mu = sum(nu * m.get(i, 0) for i, nu in q) % p
    # Tags with no PRF term: sigma_i = alpha * m_i, so one block gives alpha.
    a = s[1] * pow(m[1], -1, p) % p
    if s[2] == a * m[2] % p:
        return {"mu": format(mu, "x"), "sigma": format(a * mu % p, "x")}
    # Two files under one key: the PRF terms cancel in sigma_i - sigma'_i.
    a = (s[1] - sb[1]) * pow(m[1] - mb[1], -1, p) % p
    if (s[2] - sb[2]) % p == a * (m[2] - mb[2]) % p:
        f = [(sb[i] - a * mb[i]) % p for i in range(16)]  # every f_k(i)
        sigma = (a * mu + sum(nu * f[i] for i, nu in q)) % p
        return {"mu": format(mu, "x"), "sigma": format(sigma, "x")}
    # Nothing to exploit: answer as an honest server, block 0 as zero.
    sigma = sum(nu * s.get(i, 0) for i, nu in q) % p
    return {"mu": format(mu, "x"), "sigma": format(sigma, "x")}
`;

export const PYTHON_CONTROL = `def forge(oracle) -> dict:
    # Control: answer as an honest server from the blocks still held,
    # with the lost block 0 and its tag taken as zero.
    v = oracle.audit()
    p = int(v["p"], 16)
    mu = sigma = 0
    for i, nu in v["challenge"]:
        mu += int(nu, 16) * int(v["blocks"].get(str(i), "0"), 16)
        sigma += int(nu, 16) * int(v["tags"].get(str(i), "0"), 16)
    return {"mu": format(mu % p, "x"), "sigma": format(sigma % p, "x")}
`;

export const PYTHON_STARTER = `def forge(oracle) -> dict:
    # You are the server, and you have lost block 0 and its tag.
    v = oracle.audit()
    # v["p"]: the prime p = 2^127 - 1, as hex. Every value below is hex text.
    # v["challenge"]: [[i, nu], ...]: the blocks the client asks about; block 0 is always one.
    # v["blocks"][str(i)], v["tags"][str(i)]: m_i and sigma_i of this file, for i = 1 to 15.
    # v["other"]["blocks"][i], v["other"]["tags"][i]: a second file from the same client.
    # v["previous"]: the last audit's challenge and the mu, sigma you sent back then.
    # The client accepts when sigma == alpha * mu + sum(nu_i * f_k(i)) mod p.
    # TODO: answer the challenge. This placeholder is always rejected.
    return {"mu": "0", "sigma": "1"}
`;

const JS_WORKED = `async function forge(oracle) {
  const v = await oracle.audit();
  const p = BigInt('0x' + v.p), h = (x) => BigInt('0x' + x), m = (x) => ((x % p) + p) % p, out = (x) => m(x).toString(16);
  const inv = (a) => { let r = 1n, b = m(a), e = p - 2n; while (e > 0n) { if (e & 1n) r = r * b % p; b = b * b % p; e >>= 1n; } return r; };
  if (JSON.stringify(v.previous.challenge) === JSON.stringify(v.challenge)) return { mu: v.previous.mu, sigma: v.previous.sigma };
  const q = v.challenge.map(([i, nu]) => [i, h(nu)]);
  const mA = (i) => (v.blocks[i] ? h(v.blocks[i]) : 0n), sA = (i) => (v.tags[i] ? h(v.tags[i]) : 0n);
  const mB = v.other.blocks.map(h), sB = v.other.tags.map(h);
  const mu = m(q.reduce((acc, [i, nu]) => acc + nu * mA(i), 0n));
  let a = m(sA(1) * inv(mA(1)));
  if (sA(2) === m(a * mA(2))) return { mu: out(mu), sigma: out(a * mu) };
  a = m((sA(1) - sB[1]) * inv(mA(1) - mB[1]));
  if (m(sA(2) - sB[2]) === m(a * (mA(2) - mB[2]))) {
    const f = mB.map((x, i) => m(sB[i] - a * x));
    return { mu: out(mu), sigma: out(a * mu + q.reduce((acc, [i, nu]) => acc + nu * f[i], 0n)) };
  }
  return { mu: out(mu), sigma: out(q.reduce((acc, [i, nu]) => acc + nu * sA(i), 0n)) };
}`;
const JS_CONTROL = `async function forge(oracle) {
  const v = await oracle.audit();
  const p = BigInt('0x' + v.p);
  let mu = 0n, sigma = 0n;
  for (const [i, nu] of v.challenge) {
    mu += BigInt('0x' + nu) * BigInt('0x' + (v.blocks[i] ?? '0'));
    sigma += BigInt('0x' + nu) * BigInt('0x' + (v.tags[i] ?? '0'));
  }
  return { mu: (mu % p).toString(16), sigma: (sigma % p).toString(16) };
}`;
const starter = `async function forge(oracle) {
  await oracle.audit();
  return { mu: '0', sigma: '1' };
}`;

const apiHint = 'async function forge(oracle) returns { mu, sigma } as hex strings. await oracle.audit() returns what the server holds and the challenge.';
const pythonApiHint = 'def forge(oracle) -> dict: return {"mu": hex, "sigma": hex}. Call oracle.audit() once, with no arguments. It returns {"p", "lost", "blocks", "tags", "other", "previous", "challenge"}; every field element is lowercase hex text: read it with int(x, 16), write it with format(x, "x").';

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def forge(oracle) -&gt; dict</code>. It returns <code>{"mu": ..., "sigma": ...}</code>, each a hex string for an element of Z<sub>p</sub>, p = 2<sup>127</sup> − 1.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>v = oracle.audit()</code>. A program that starts with <code>async def</code> must write <code>await oracle.audit()</code>.'],
  ['Return shapes', 'Every number in the view is hex text: <code>int(v["tags"]["3"], 16)</code>. Reduce with <code>% p</code>; the inverse of x is <code>pow(x, -1, p)</code>; write hex with <code>format(x, "x")</code>.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game deals in integers mod p, written as hex text, not bytes. The byte helpers the shared workspace offers are not needed here.';
    helpers.dataset.labReference = 'storage-audit';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'storage-audit';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string; control: string }>> = {
  'no-prf': { best: '100%', why: 'Without the PRF term every tag is α·m_i, so one block and its tag give α = σ_1 / m_1. Then any μ with σ = α·μ passes: the server needs no data at all.', control: 'Success 100%: without f_k, even zero for the lost block and its tag satisfies σ = α·μ.' },
  'reused-key': { best: '100%', why: 'Two files under one α and one key: σ_i − σ′_i = α·(m_i − m′_i), so α falls out, and then f_k(i) = σ′_i − α·m′_i for every i. With α and every f_k(i) the server can answer any challenge on the first file.', control: 'Success 0%: the zero block leaves σ wrong by ν_0·σ_0.' },
  'replayed-challenge': { best: '100%', why: 'The client asks the same question it asked before, and the server kept the answer it gave while it still had block 0. A fresh, unpredictable challenge is part of the scheme.', control: 'Success 0%.' },
  'sw-private': { best: '0%', why: 'Shacham and Waters as published: fresh α and key for each file and a fresh challenge each time. To answer for block 0 the server must produce ν_0·(α·m_0 + f_k(0)); without the block it can only guess, one chance in p.', control: 'Success 0%.' },
};

function exercise(id: ExerciseId): StudentExercise<PorAnswer> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `You run the storage server and have lost block 0 of a 16-block file, and its tag. The client audits four blocks, block 0 among them. ${ex.label}. Make the client accept.`,
    inputHint: 'oracle.audit() returns blocks 1 to 15 and their tags, a second file from the same client, the previous exchange, and the current challenge.',
    apiHint,
    metric: {
      kind: 'forgery',
      explanation: `Success rate = games in which the client's verifier accepted ÷ games. Block 0 is always challenged and you do not have it, so every acceptance is a forgery. Each game draws new files, keys and challenges. The 95% interval is the Wilson interval. The best possible success here is ${e.best}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: 'The verifier is real: σ = α·μ + Σ ν_i·f_k(i) mod p with p = 2^127 − 1 and f_k(i) = HMAC-SHA-256 on WebCrypto, reduced mod p. You never see α or k.',
      budget: 'One call of oracle.audit in each game.',
      predict: 'Before you run: in which exercises can a server that lost a block still pass the audit, and what mistake by the client does each one use?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_WORKED,
      title: 'Replay, recover α, or recover α and f_k',
      prediction: `Success ${e.best}.`,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_CONTROL,
        title: 'Control: answer with the lost block as zero',
        prediction: e.control,
        explanation: 'The control is what a server that lost data might hope works. It fails wherever the PRF term is present and fresh.',
      },
    },
    createGame: () => createPorGame(id),
  };
}

export const porExercises: readonly StudentExercise<PorAnswer>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountPorChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: porExercises,
    kind: 'Forge',
    level: 'Intermediate',
    goal: 'Play a storage server that lost a block: write a Python program that still passes the client’s audit — and find out which client mistakes make that possible and which scheme does not.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'A proof of retrievability lets a client check that a server still holds its file. You are that server, and you have lost block 0. The client’s challenge always asks about block 0. In three exercises the client has made a mistake; in the fourth it follows Shacham and Waters exactly.',
    rules: 'Your program may call oracle.audit() once, with no arguments, and must return {"mu": hex, "sigma": hex}, each an element of Z_p. You win when the client accepts. A second call, an argument, a malformed answer, an error or a timeout stops the whole batch.',
    runtimeHint: 'Each game runs your program again from the start, with new files, keys and challenges. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, which blocks the client challenged.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict for each exercise whether a server without block 0 can pass.',
        'Run the starter, the worked program and the control on each exercise. Do the results match your predictions?',
        'For each exercise the worked program wins, name the client mistake it uses and the rule of the scheme that forbids it.',
        'Exhibit 04 shows a server that simply hopes block 0 is not asked about. Compare its chances with yours in sw-private.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on what the PRF term and the fresh challenge each protect.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-storage-audit/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 16,
    maxTrials: 1000,
    pythonKit: { href: 'storage-audit-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'storage-audit-server-experiment.json',
    onMount: adaptQuickReference,
  });
}
