import { hex32, P, toHex } from '../por/field';
import { PrivateVerifier, toWire } from '../por/audit';
import { randomElement, webRandom } from '../por/params';
import { setup, type ExperimentRequest, type ExperimentResult, type Mode } from '../stats/experiment';
import { approxDetection, cancellingWeight, exactDetection, pdpBounds, rejectionGap, smallestC } from '../stats/trials';
import { wilson } from '../rng';
import { checkList } from './checks';
import { bigStrip } from './strip';
import { evidenceRetired, h, numberInput, panelIntro, rawData, readNumber, select, selectWrap, threatModel, verdict } from './dom';

export const NEGATIVE_CLAIM =
  'Passing this audit means the challenged blocks were available now. It does not mean the file is still there tomorrow, nor that unchallenged blocks survive — a server that drops a small fraction passes most audits.';

/** The run is stopped and reported incomplete after this long. */
export const BUDGET_MS = 30_000;
const SVG = 'http://www.w3.org/2000/svg';
const f5 = (x: number): string => x.toFixed(5);
/** 5.0e-39 → “5.0 × 10⁻³⁹”. */
export const sci = (x: number): string => {
  const [m, e] = x.toExponential(1).split('e');
  return `${m} × 10${e.replace(/^\+/, '').replace(/[-0-9]/g, (ch) => '⁻⁰¹²³⁴⁵⁶⁷⁸⁹'['-0123456789'.indexOf(ch)])}`;
};

interface Point { readonly c: number; readonly k: number; readonly n: number }

function plot(nBlocks: number, d: number, points: readonly Point[]): SVGSVGElement {
  const W = 560, H = 260, L = 48, R = 16, T = 14, B = 40;
  const xMax = nBlocks <= 1000 ? nBlocks : 2000;
  const x = (c: number): number => L + (c / xMax) * (W - L - R);
  const y = (p: number): number => T + (1 - p) * (H - T - B);
  const el = <K extends keyof SVGElementTagNameMap>(tag: K, attrs: Record<string, string>, text?: string): SVGElementTagNameMap[K] => {
    const e = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    if (text) e.textContent = text;
    return e;
  };
  const svg = el('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart', role: 'img', 'aria-label': `Detection probability against blocks challenged, for ${d} bad blocks in ${nBlocks}; the same values are in the table below.` });
  for (const p of [0, 0.25, 0.5, 0.75, 1]) {
    svg.append(el('line', { x1: String(L), x2: String(W - R), y1: String(y(p)), y2: String(y(p)), class: 'grid' }));
    svg.append(el('text', { x: String(L - 6), y: String(y(p) + 4), 'text-anchor': 'end', class: 'tick' }, p.toFixed(2)));
  }
  for (const c of [0, xMax / 4, xMax / 2, (3 * xMax) / 4, xMax]) svg.append(el('text', { x: String(x(c)), y: String(H - B + 16), 'text-anchor': 'middle', class: 'tick' }, String(Math.round(c))));
  svg.append(el('text', { x: String((L + W - R) / 2), y: String(H - 6), 'text-anchor': 'middle', class: 'axis-label' }, 'blocks challenged per audit, c'));
  const curve = (fn: (c: number) => number): string => Array.from({ length: 121 }, (_, j) => Math.round((j / 120) * Math.min(xMax, nBlocks))).map((c, j) => `${j ? 'L' : 'M'}${x(c).toFixed(1)} ${y(fn(c)).toFixed(1)}`).join('');
  svg.append(el('path', { d: curve((c) => approxDetection(nBlocks, d, c)), class: 'curve-approx' }));
  svg.append(el('path', { d: curve((c) => exactDetection(nBlocks, d, c)), class: 'curve' }));
  for (const p of points) {
    const ci = wilson(p.k, p.n);
    const g = el('g', { class: 'measured' });
    g.append(el('title', {}, `c = ${p.c}: ${p.k} of ${p.n} audits detected (${f5(p.k / p.n)}; 95% interval ${f5(ci.lo)} to ${f5(ci.hi)})`));
    g.append(el('line', { x1: String(x(p.c)), x2: String(x(p.c)), y1: String(y(ci.lo)), y2: String(y(ci.hi)), class: 'ci-bar' }));
    g.append(el('circle', { cx: String(x(p.c)), cy: String(y(p.k / p.n)), r: '5', class: 'marker-dot' }));
    svg.append(g);
  }
  return svg;
}

/** Exhibit 04 — a server that silently drops (or alters) blocks; many audits; the formula beside the measurement. */
export function renderCheatPanel(root: HTMLElement): void {
  const nSel = select('cs-n', [['100', '100'], ['1000', '1,000'], ['10000', '10,000']], '1000');
  const dIn = numberInput('cs-d', '10', 6);
  const cIn = numberInput('cs-c', '300', 6);
  const modeSel = select('cs-mode', [['drop', 'Drops them (block and tag gone)'], ['alter', 'Alters them (each + 1, tag kept)']], 'drop');
  const auditsSel = select('cs-audits', [['100', '100'], ['500', '500'], ['1000', '1,000']], '500');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'cs-run' }, 'Run the audits');
  const stop = h('button', { type: 'button', class: 'btn btn-ghost', id: 'cs-stop', disabled: true }, 'Stop');
  const status = h('p', { id: 'cs-status', role: 'status', 'aria-live': 'polite', class: 'help' }, 'Not run yet.');
  const formula = h('div', { id: 'cs-formula' });
  const out = h('div', { id: 'cs-out', 'aria-live': 'polite' });
  const plotBox = h('div', { id: 'cs-plot', class: 'chart-box' });
  let points: Point[] = [];
  let paramsKey = '';
  let worker: Worker | null = null;

  const read = (): ExperimentRequest | null => {
    const n = Number(nSel.value);
    const d = readNumber(dIn, 0, n, true);
    const c = readNumber(cIn, 1, n, true);
    if (d === null || c === null) return null;
    return { n, d, c, audits: Number(auditsSel.value), mode: modeSel.value as Mode, budgetMs: BUDGET_MS };
  };

  function drawFormula(): void {
    const r = read();
    if (!r) {
      formula.replaceChildren(verdict('fail', `REFUSED — bad blocks d must be a whole number from 0 to ${Number(nSel.value).toLocaleString('en-US')}, and blocks challenged c from 1 to ${Number(nSel.value).toLocaleString('en-US')}. A challenge of 0 blocks is refused.`));
      formula.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    const { n, d, c } = r;
    const b = pdpBounds(n, d, c);
    const gap = rejectionGap(n, d, c, P);
    const c95 = d > 0 ? smallestC(n, d, 0.95) : null;
    const c99 = d > 0 ? smallestC(n, d, 0.99) : null;
    formula.replaceChildren(
      h(
        'dl',
        { class: 'readout', id: 'cs-formula-values' },
        h('dt', {}, 'Hit probability, exact: 1 − C(n − d, c) / C(n, c)'), h('dd', {}, h('strong', { 'data-field': 'exact' }, f5(exactDetection(n, d, c))), ' — the chance a challenge names at least one bad block (without replacement, as the audits draw)'),
        h('dt', {}, 'Approximation: 1 − (1 − d/n)^c'), h('dd', { 'data-field': 'approx' }, `${f5(approxDetection(n, d, c))} (as if blocks were drawn with replacement)`),
        h('dt', {}, 'Rejection probability, this server'), h('dd', { 'data-field': 'reject', 'data-eps-max': String(gap.epsMax) }, gap.epsMax === 0
          ? `equal to the hit probability: with ${d < 2 ? 'fewer than two bad blocks' : 'one block per challenge'} a challenge cannot name two bad blocks, and one bad block is always caught`
          : `the hit probability minus ε, where 0 ≤ ε ≤ P(two or more hits) / (p − 1) = ${f5(gap.atLeastTwo)} / (p − 1) ≈ ${sci(gap.epsMax)}: two or more bad blocks go unnoticed only if their weights cancel mod p`),
        h('dt', {}, 'Ateniese et al.’s bounds'), h('dd', { 'data-field': 'bounds' }, `${f5(b.lo)} ≤ exact ≤ ${f5(b.hi)}`),
        h('dt', {}, 'Smallest c for a 95% / 99% hit'), h('dd', { 'data-field': 'smallest' }, d === 0 ? 'none: there is nothing to detect' : `${c95} / ${c99} blocks`),
      ),
    );
    const key = `${n}/${d}/${r.mode}`;
    if (key !== paramsKey) {
      if (points.length) out.replaceChildren(evidenceRetired('The file size, the number of bad blocks or the server’s behaviour changed, so the measured points were retired. Press Run the audits.'));
      points = [];
      paramsKey = key;
    }
    plotBox.replaceChildren(plot(n, d, points), h('ul', { class: 'strip-legend', role: 'list', 'aria-label': 'Key to the chart' }, h('li', { class: 'key-exact' }, '━ exact formula'), h('li', { class: 'key-approx' }, '┅ with-replacement approximation'), h('li', { class: 'key-measured' }, '● measured, with its 95% interval')), table(n, d));
  }

  function table(n: number, d: number): HTMLElement {
    const grid = [...new Set([1, 10, 50, 100, 200, 300, 460, ...points.map((p) => p.c)])].filter((c) => c <= n).sort((a, b) => a - b);
    return h(
      'div',
      { class: 'table-wrap', role: 'region', 'aria-label': 'The chart as a table', tabindex: '0' },
      h(
        'table',
        { class: 'kat-table compact', id: 'cs-plot-table' },
        h('caption', { class: 'sr-caption' }, 'Detection probability by blocks challenged: formula and measurement'),
        h('thead', {}, h('tr', {}, ...['c', 'Exact', 'Approximation', 'Measured (audits)', '95% interval'].map((t) => h('th', { scope: 'col' }, t)))),
        h(
          'tbody',
          {},
          ...grid.map((c) => {
            const p = points.filter((q) => q.c === c).at(-1);
            const ci = p ? wilson(p.k, p.n) : null;
            return h('tr', { 'data-c': String(c) }, h('td', {}, String(c)), h('td', {}, f5(exactDetection(n, d, c))), h('td', {}, f5(approxDetection(n, d, c))), h('td', {}, p ? `${f5(p.k / p.n)} (${p.k} of ${p.n})` : '—'), h('td', {}, ci ? `${f5(ci.lo)} to ${f5(ci.hi)}` : '—'));
          }),
        ),
      ),
    );
  }

  function showResult(res: ExperimentResult): void {
    const detected = res.records.filter((r) => !r.accepted).length;
    const done = res.records.length;
    const hit = res.records.filter((r) => r.hits > 0).length;
    const hitAccepted = res.records.filter((r) => r.hits > 0 && r.accepted).length;
    const missRejected = res.records.filter((r) => r.hits === 0 && !r.accepted).length;
    const runEps = rejectionGap(res.n, res.d, res.c, P).epsMax;
    if (!res.completed) {
      out.replaceChildren(verdict('fail', `NOT COMPLETED WITHIN THE BUDGET — ${done} of ${res.audits} audits ran in ${BUDGET_MS / 1000} seconds. No rate is reported for an unfinished run.`));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'incomplete');
      return;
    }
    points.push({ c: res.c, k: detected, n: done });
    const ci = wilson(detected, done);
    const exact = exactDetection(res.n, res.d, res.c);
    const all = res.d === res.n;
    out.replaceChildren(
      bigStrip('cs-strip', res.n, res.corrupted, res.mode === 'drop' ? 'dropped' : 'altered'),
      h(
        'dl',
        { class: 'readout', id: 'cs-measured' },
        h('dt', {}, 'Audits run'), h('dd', { 'data-field': 'audits' }, String(done)),
        h('dt', {}, 'Blocks challenged per audit'), h('dd', { 'data-field': 'c' }, String(res.c)),
        h('dt', {}, 'Block reads in all'), h('dd', {}, (done * res.c).toLocaleString('en-US')),
        h('dt', {}, 'Audits that hit a bad block'), h('dd', {}, h('span', { 'data-field': 'hits' }, String(hit)), ' — measured hit rate ', h('span', { 'data-field': 'hit-rate' }, f5(hit / done))),
        h('dt', {}, 'Audits the verifier rejected'), h('dd', { 'data-field': 'detected' }, String(detected)),
        h('dt', {}, 'Measured rejection rate'), h('dd', {}, h('strong', { 'data-field': 'rate' }, f5(detected / done))),
        h('dt', {}, '95% interval (Wilson)'), h('dd', { 'data-field': 'ci' }, `${f5(ci.lo)} to ${f5(ci.hi)}`),
        h('dt', {}, 'Hits the verifier accepted'), h('dd', { 'data-field': 'hit-accepted' }, `${hitAccepted} — ${runEps === 0 ? 'none can be: no audit here can name two bad blocks, and one is always caught' : `only weights that cancel allow one; the chance of even one in ${done} audits is at most ${sci(runEps * done)}`}`),
        h('dt', {}, 'Misses the verifier rejected'), h('dd', { 'data-field': 'miss-rejected' }, `${missRejected} (an honest answer always verifies)`),
        h('dt', {}, 'Exact hit probability'), h('dd', { 'data-field': 'exact-again' }, `${f5(exact)} — ${exact >= ci.lo && exact <= ci.hi ? 'inside' : 'outside'} the rejection rate’s interval in this run`),
      ),
      all
        ? verdict('fail', `EVERY AUDIT FAILED — the server holds none of the ${res.n} blocks. The data is gone.`)
        : res.d === 0
          ? verdict('pass', `ALL ${done} AUDITS PASSED — the server kept every block.`)
          : verdict('alarm', `${detected} OF ${done} AUDITS CAUGHT THE SERVER — ${done - detected} passed although ${res.d} blocks were ${res.mode === 'drop' ? 'gone' : 'altered'}.`),
      h('p', { class: 'help' }, `This is a statistical demonstration: the numbers change from run to run. In this run ${hit} audits hit a bad block and ${detected} were rejected. That every miss passed is correctness and always holds; that every hit was rejected is an observation of this run, not a theorem — see “Two bad blocks that cancel” below. The tests check the formulas exactly, never this rate.`),
      rawData('cs-raw', 'The run as data', res),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', all ? 'data-gone' : res.d === 0 ? 'all-passed' : 'measured');
    drawFormula();
  }

  function start(): void {
    const req = read();
    drawFormula();
    if (!req) return;
    worker?.terminate();
    const w = new Worker(new URL('../stats/trials.worker.ts', import.meta.url), { type: 'module' });
    worker = w;
    run.setAttribute('disabled', '');
    stop.removeAttribute('disabled');
    out.setAttribute('aria-busy', 'true');
    status.textContent = `Tagging ${req.n.toLocaleString('en-US')} blocks and running ${req.audits} audits in a background worker…`;
    status.dataset.state = 'running';
    const finish = (): void => {
      w.terminate();
      if (worker === w) worker = null;
      run.removeAttribute('disabled');
      stop.setAttribute('disabled', '');
      out.removeAttribute('aria-busy');
    };
    w.onmessage = (e: MessageEvent<{ type: string; done?: number; result?: ExperimentResult; message?: string }>) => {
      if (worker !== w) return;
      if (e.data.type === 'progress') status.textContent = `${e.data.done} of ${req.audits} audits done…`;
      else if (e.data.type === 'done') {
        finish();
        const r = e.data.result!;
        status.textContent = r.completed ? `Done: ${r.records.length} audits.` : `Stopped by the ${BUDGET_MS / 1000}-second budget after ${r.records.length} audits.`;
        status.dataset.state = r.completed ? 'complete' : 'incomplete';
        showResult(r);
      } else {
        finish();
        status.textContent = `The run failed: ${e.data.message}`;
        status.dataset.state = 'error';
      }
    };
    w.postMessage(req);
    stop.onclick = () => {
      finish();
      status.textContent = 'Stopped. The run was cancelled before it finished, so it reports nothing.';
      status.dataset.state = 'stopped';
      out.replaceChildren(evidenceRetired('The run was stopped before it finished; no rate is reported.'));
    };
  }

  for (const el of [nSel, modeSel]) el.addEventListener('change', drawFormula);
  for (const el of [dIn, cIn]) el.addEventListener('input', drawFormula);
  run.addEventListener('click', start);

  // ── The negative-claim fixture ────────────────────────────────────────────
  const fxRun = h('button', { type: 'button', class: 'btn btn-primary', id: 'cs-fixture-run' }, 'Run one audit');
  const fxOut = h('div', { id: 'cs-fixture-out', 'aria-live': 'polite' });
  fxRun.addEventListener('click', async () => {
    fxRun.setAttribute('disabled', '');
    fxOut.setAttribute('aria-busy', 'true');
    const s = await setup(1000, 1, 'drop', webRandom);
    const verifier = new PrivateVerifier(s.state, webRandom, s.prfCache);
    const q = verifier.challenge(10);
    const wire = toWire(q);
    const response = s.server.respond(wire);
    const r = await verifier.verify(q, response);
    const dropped = [...s.corrupted][0];
    fxRun.removeAttribute('disabled');
    fxOut.removeAttribute('aria-busy');
    const missed = r.accepted && !q.some((x) => x.i === dropped);
    fxOut.replaceChildren(
      bigStrip('cs-fixture-strip', 1000, [dropped], 'dropped'),
      h('p', {}, `Challenged blocks: ${q.map((x) => `#${x.i}`).join(', ')}. The dropped block: #${dropped}.`),
      checkList('cs-fixture-checks', r.rows),
      missed
        ? verdict('alarm', 'AUDIT PASSED — AND A BLOCK IS MISSING.')
        : verdict('fail', `DETECTED — this challenge named block #${dropped}; that happens in one audit in 100.`),
      missed ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What one passed audit does NOT show'), h('p', {}, NEGATIVE_CLAIM)) : '',
      rawData('cs-fixture-raw', 'This audit as data', { n: 1000, dropped, alpha: hex32(s.state.alpha), prfKey: toHex(s.state.prfKey), blockDropped: hex32(s.stored.blocks[dropped]), challenge: wire, response, accepted: r.accepted }),
    );
    fxOut.querySelector('.verdict')?.setAttribute('data-verdict', missed ? 'passed-block-missing' : 'detected');
  });

  // ── Two altered blocks whose weights cancel (review S1) ────────────────────
  const cancelRun = h('button', { type: 'button', class: 'btn btn-primary', id: 'cs-cancel-run' }, 'Build a cancelling challenge');
  const cancelOut = h('div', { id: 'cs-cancel-out', 'aria-live': 'polite' });
  cancelRun.addEventListener('click', async () => {
    cancelRun.setAttribute('disabled', '');
    cancelOut.setAttribute('aria-busy', 'true');
    const s = await setup(100, 2, 'alter', webRandom);
    const [a, b] = [...s.corrupted].sort((x, y) => x - y);
    const verifier = new PrivateVerifier(s.state, webRandom, s.prfCache);
    const others = verifier.challenge(10).filter((x) => x.i !== a && x.i !== b).slice(0, 8);
    const nuA = randomElement(webRandom);
    const nuB = cancellingWeight('alter', nuA, s.prfCache[a], s.prfCache[b]);
    const q = [{ i: a, nu: nuA }, { i: b, nu: nuB }, ...others];
    const control = [{ i: a, nu: nuA }, { i: b, nu: randomElement(webRandom) }, ...others];
    const wire = toWire(q);
    const wireControl = toWire(control);
    const response = s.server.respond(wire);
    const responseControl = s.server.respond(wireControl);
    const r = await verifier.verify(q, response);
    const rc = await verifier.verify(control, responseControl);
    cancelRun.removeAttribute('disabled');
    cancelOut.removeAttribute('aria-busy');
    cancelOut.replaceChildren(
      bigStrip('cs-cancel-strip', 100, [a, b], 'altered'),
      h('p', {}, `Altered blocks: #${a} and #${b}, both challenged. Weights on them: ν = ${hex32(nuA)} and p − ν = ${hex32(nuB)}.`),
      checkList('cs-cancel-checks', r.rows),
      r.accepted
        ? verdict('alarm', `ACCEPTED — AND BOTH CHALLENGED BAD BLOCKS ARE ALTERED. The two +1 changes enter μ as ν + (p − ν) ≡ 0, so the equation holds. Random weights do this with probability 1/(p − 1) ≈ ${sci(1 / Number(P - 1n))} per audit with two hits.`)
        : verdict('fail', 'REJECTED — the weights did not cancel.'),
      h('p', { 'data-field': 'control' }, rc.accepted ? 'Control (second weight drawn at random): accepted.' : 'Control, the same challenge with the second weight drawn at random: rejected ✕ — the hits are caught unless the weights cancel.'),
      rawData('cs-cancel-raw', 'Both challenges as data', { n: 100, altered: [a, b], alpha: hex32(s.state.alpha), prfKey: toHex(s.state.prfKey), challenge: wire, response, accepted: r.accepted, control: { challenge: wireControl, response: responseControl, accepted: rc.accepted } }),
    );
    cancelOut.querySelector('.verdict')?.setAttribute('data-verdict', r.accepted ? 'accepted-hits-cancelled' : 'rejected');
    cancelOut.querySelector('[data-field="control"]')?.setAttribute('data-accepted', String(rc.accepted));
  });

  root.replaceChildren(
    panelIntro(
      'A cheating server',
      'Now the server misbehaves. It silently loses some blocks — or changes them — and answers every audit anyway, filling in zero for what it lost. An audit can catch it only if the challenge happens to name a bad block — a hit. How often is that, and is a hit always caught?',
      'Ateniese et al. worked out the first: with n blocks, d of them bad and c challenged, the challenge misses every bad block with probability C(n − d, c)/C(n, c). Run real audits — fresh challenges, the server’s real answers, the client’s real check — and set the measured hit and rejection rates beside the formula.',
    ),
    h(
      'div',
      { class: 'controls' },
      h('div', { class: 'control' }, h('label', { for: 'cs-n' }, 'Blocks in the file, n'), selectWrap(nSel)),
      h('div', { class: 'control' }, h('label', { for: 'cs-d' }, 'Bad blocks, d'), dIn),
      h('div', { class: 'control' }, h('label', { for: 'cs-mode' }, 'The server'), selectWrap(modeSel)),
      h('div', { class: 'control' }, h('label', { for: 'cs-c' }, 'Blocks challenged per audit, c'), cIn),
      h('div', { class: 'control' }, h('label', { for: 'cs-audits' }, 'Audits to run, N'), selectWrap(auditsSel)),
      h('div', { class: 'action-row' }, run, stop),
    ),
    formula,
    status,
    out,
    plotBox,
    h('p', { class: 'help' }, 'The file here is the lab’s test file (block i = the first 15 bytes of SHA-256 of “block” and i), tagged under fresh keys each run. To run hundreds of audits quickly, the verifier reuses the f_k(i) values it computed while tagging — the same HMAC outputs it would recompute from k. Runs stop after 30 seconds and then report nothing.'),
    h(
      'section',
      { class: 'fixture-card', id: 'cs-fixture', 'aria-labelledby': 'cs-fixture-title' },
      h('h3', { id: 'cs-fixture-title' }, 'One dropped block in 1,000, ten blocks challenged'),
      h('p', {}, 'The server has lost exactly one block of 1,000. The client runs one audit of 10 random blocks. Every check the client makes is real.'),
      fxRun,
      fxOut,
    ),
    h(
      'section',
      { class: 'fixture-card', id: 'cs-cancel', 'aria-labelledby': 'cs-cancel-title' },
      h('h3', { id: 'cs-cancel-title' }, 'Two bad blocks that cancel'),
      h('p', {}, 'A hit is not a guaranteed rejection. The altering server adds 1 to each bad block and keeps its tag, so its μ is off by the sum of the weights on the bad blocks it was asked for. If those weights sum to 0 mod p, the error vanishes. Here the page builds such a challenge on purpose — weights ν and p − ν on two altered blocks, plus eight good blocks — and, beside it, the same challenge with the second weight drawn at random.'),
      cancelRun,
      cancelOut,
    ),
    h(
      'dl',
      { class: 'readout', id: 'cs-statements' },
      h('dt', {}, 'Hit'), h('dd', {}, 'The challenge names at least one bad block. Exact: 1 − C(n − d, c)/C(n, c). A property of the sampling, true of any scheme that samples this way.'),
      h('dt', {}, 'Rejection'), h('dd', {}, 'The verifier’s equation fails. For these two servers it needs a hit, and one bad block is always caught; two or more are missed only when their weights cancel, which fresh uniform weights do with probability at most 1/(p − 1) per audit. So the rejection probability is the hit probability minus at most P(two or more hits)/(p − 1).'),
      h('dt', {}, 'Retrievability'), h('dd', {}, 'Whether the whole file can be got back. That is the extractor theorem in exhibit 07, about a server that passes a fraction of many audits; these runs use the lab’s test blocks and attempt no extraction.'),
    ),
    threatModel({
      attacker: 'The storage server: it chooses which blocks to lose or change, and answers every audit.',
      access: 'The coded blocks and tags it kept; each challenge as it arrives. It never sees α or k.',
      trusted: 'The client’s secrets; HMAC-SHA-256 as a PRF; challenges drawn with crypto.getRandomValues, so the server cannot predict them.',
      success: 'For the server: audits passed although blocks are missing. For the client: an audit that fails.',
      notShown: 'Whether the file can still be rebuilt — that is the erasure code’s job (exhibit 06) — or what a smarter server, one that answers some challenges and refuses others, can get away with.',
    }),
  );
  drawFormula();
}
