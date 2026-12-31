import { bytesToBig, hex32, mod, P, toHex } from '../por/field';
import { challengeProblem, PrivateVerifier, sampleChallenge, toWire, type AuditResult, type Challenge, ChallengeError } from '../por/audit';
import type { ClientState } from '../por/params';
import { tagAll, type StoredFile } from '../por/tag';
import { StorageServer, type Behaviour, type ServerResponse } from '../server/sim';
import { testBlocks } from '../stats/trials';
import { checkList } from './checks';
import { currentFile, onFileChange } from './store';
import { blockStrip, stripLegend } from './strip';
import { evidenceRetired, h, numberInput, panelIntro, rawData, readNumber, select, selectWrap, threatModel, verdict } from './dom';

/** The brief's fixed example: 8 test blocks, α = SHA-256("alpha") mod p, k = "storage-audit-prf-key". */
export const KAT_CHALLENGE: Challenge = [{ i: 1, nu: 3n }, { i: 4, nu: 7n }, { i: 6, nu: 11n }];
async function katFile(): Promise<{ state: ClientState; stored: StoredFile }> {
  const blocks = await testBlocks(8);
  const alpha = mod(bytesToBig(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('alpha')))));
  const prfKey = new TextEncoder().encode('storage-audit-prf-key');
  const tags = await tagAll(alpha, prfKey, blocks);
  return { state: { alpha, prfKey, n: 8, k: 8, p: P, fileBytes: 120, points: blocks.map((_, i) => i + 1), fileId: 'brief-kat' }, stored: { n: 8, blocks, tags } };
}

/** Exhibit 03 — challenge, response, verification, every value shown. */
export function renderAuditPanel(root: HTMLElement): void {
  const fileSel = select('au-file', [['current', 'The file from exhibit 02 (fresh keys)'], ['kat', 'The brief’s 8 test blocks and fixed challenge']], 'current');
  const cInput = numberInput('au-c', '3', 4);
  const alterSel = select('au-alter', [['none', 'Keeps every block unchanged']], 'none');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'au-run' }, 'Run an audit');
  const out = h('div', { id: 'au-out', 'aria-live': 'polite' });
  const edgeOut = h('div', { id: 'au-edge-out', 'aria-live': 'polite' });
  let generation = 0;
  let lastN = -1;

  async function load(): Promise<{ state: ClientState; stored: StoredFile; label: string }> {
    if (fileSel.value === 'kat') return { ...(await katFile()), label: 'the brief’s 8 test blocks' };
    const { text, enc } = await currentFile();
    return { state: enc.state, stored: enc.stored, label: `exhibit 02’s file (“${text.length > 30 ? `${text.slice(0, 30)}…` : text}”)` };
  }

  function fillAlter(n: number): void {
    if (n === lastN) return;
    lastN = n;
    const keep = alterSel.value;
    alterSel.replaceChildren(h('option', { value: 'none' }, 'Keeps every block unchanged'), ...Array.from({ length: n }, (_, i) => h('option', { value: String(i) }, `Adds 1 to block ${i}, keeps its tag`)));
    alterSel.value = Number(keep) < n ? keep : 'none';
  }

  async function render(): Promise<void> {
    const mine = ++generation;
    out.setAttribute('aria-busy', 'true');
    const { state, stored, label } = await load();
    if (mine !== generation) return;
    out.removeAttribute('aria-busy');
    fillAlter(state.n);
    const kat = fileSel.value === 'kat';
    cInput.disabled = kat;
    let q: Challenge;
    if (kat) q = KAT_CHALLENGE;
    else {
      const c = readNumber(cInput, 0, state.n, true);
      try {
        q = sampleChallenge(state.n, c ?? Number.NaN);
      } catch (e) {
        out.replaceChildren(verdict('fail', `REFUSED — ${e instanceof ChallengeError ? e.message : `the challenge size must be a whole number from 1 to ${state.n}.`} Nothing was sent to the server.`));
        out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-size');
        return;
      }
    }
    const altered = alterSel.value === 'none' ? null : Number(alterSel.value);
    const behaviour: Behaviour = altered === null ? { kind: 'honest' } : { kind: 'alter', blocks: new Set([altered]) };
    const server = new StorageServer(stored, behaviour);
    const response = server.respond(toWire(q));
    const result = await new PrivateVerifier(state).verify(q, response);
    if (mine !== generation) return;
    const challenged = new Set(q.map((x) => x.i));
    out.replaceChildren(...auditView(state, q, response, result, label, altered, challenged));
    const v = out.querySelector('.verdict');
    v?.setAttribute('data-verdict', result.accepted ? (altered !== null ? 'accepted-altered-unchallenged' : 'accepted') : 'rejected');
    out.append(rawData('au-raw', 'The audit as data', {
      file: kat ? 'kat' : 'exhibit-02',
      n: state.n,
      alpha: hex32(state.alpha),
      prfKey: toHex(state.prfKey),
      blocks: stored.blocks.map(hex32),
      tags: stored.tags.map(hex32),
      altered,
      challenge: toWire(q),
      response,
      accepted: result.accepted,
    }));
  }

  // ── Edge cases: each fails closed and says why ───────────────────────────
  async function edge(kind: 'size' | 'range' | 'malformed'): Promise<void> {
    const { state, stored } = await load();
    const server = new StorageServer(stored, kind === 'malformed' ? { kind: 'malformed' } : { kind: 'honest' });
    let sent = 0;
    const send = (q: Challenge): ServerResponse => { sent++; return server.respond(toWire(q)); };
    if (kind === 'size') {
      let refused = '';
      try { sampleChallenge(state.n, 0); } catch (e) { refused = (e as Error).message; }
      edgeOut.replaceChildren(verdict('fail', `REFUSED — ${refused} Messages sent to the server: ${sent}.`));
      edgeOut.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-size');
    } else if (kind === 'range') {
      const q: Challenge = [{ i: 0, nu: 5n }, { i: state.n, nu: 9n }];
      const problem = challengeProblem(q, state.n);
      if (problem === null) send(q);
      edgeOut.replaceChildren(verdict('fail', `REFUSED BEFORE SENDING — a challenge naming block ${state.n} in a file of ${state.n} blocks (0 to ${state.n - 1}). ${problem ?? ''} Messages sent to the server: ${sent}.`));
      edgeOut.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-range');
    } else {
      const q = sampleChallenge(state.n, Math.min(3, state.n));
      const response = send(q);
      const r = await new PrivateVerifier(state).verify(q, response);
      edgeOut.replaceChildren(
        h('p', { class: 'wrap' }, 'The server answered μ = ', h('code', {}, response.mu), ` — that is p itself, ${P}, which is not an element of Z_p.`),
        checkList('au-edge-checks', r.rows),
        r.accepted ? verdict('alarm', 'ACCEPTED A MALFORMED RESPONSE.') : verdict('fail', `REJECTED AS MALFORMED — ${r.reason} The equation was never evaluated.`),
      );
      edgeOut.querySelector('.verdict')?.setAttribute('data-verdict', r.accepted ? 'accepted-malformed' : 'malformed');
    }
  }

  const retire = (): void => {
    if (out.querySelector('.verdict')) out.replaceChildren(evidenceRetired('The settings changed, so the audit above was retired. Press Run an audit.'));
  };
  for (const el of [fileSel, alterSel]) el.addEventListener('change', retire);
  cInput.addEventListener('input', retire);
  run.addEventListener('click', () => void render());
  onFileChange(() => {
    lastN = -1;
    if (fileSel.value === 'current' && out.querySelector('.verdict')) out.replaceChildren(evidenceRetired('Exhibit 02 encoded a new file, so this audit of the old one was retired. Press Run an audit.'));
  });

  root.replaceChildren(
    panelIntro(
      'An honest audit',
      'The client picks a few blocks at random and a random weight ν for each. The server multiplies each challenged block by its weight and adds them up — that is μ — and does the same with the tags — that is σ. Two numbers, however many blocks were asked for.',
      'The client cannot check μ against the file (it no longer has it), but it can check σ: because every tag is α·m_i + f_k(i), a correct answer must satisfy σ = α·μ + Σ ν_i·f_k(i). Only someone holding α and k can compute the right side.',
    ),
    h(
      'div',
      { class: 'controls' },
      h('div', { class: 'control' }, h('label', { for: 'au-file' }, 'File'), selectWrap(fileSel)),
      h('div', { class: 'control' }, h('label', { for: 'au-c' }, 'Blocks to challenge, c'), cInput, h('p', { class: 'help', id: 'au-c-help' }, 'A whole number from 1 to the number of coded blocks. 0 is refused.')),
      h('div', { class: 'control' }, h('label', { for: 'au-alter' }, 'The server'), selectWrap(alterSel), h('p', { class: 'help' }, 'Break it yourself: change one block and see whether this audit notices.')),
      h('div', { class: 'action-row' }, run),
    ),
    out,
    h('h3', {}, 'Malformed exchanges'),
    h('p', {}, 'Each of these fails closed, and says why.'),
    h(
      'div',
      { class: 'action-row' },
      h('button', { type: 'button', class: 'btn btn-ghost', id: 'au-zero', onclick: () => void edge('size') }, 'Challenge 0 blocks'),
      h('button', { type: 'button', class: 'btn btn-ghost', id: 'au-range', onclick: () => void edge('range') }, 'Challenge a block past the end'),
      h('button', { type: 'button', class: 'btn btn-ghost', id: 'au-malformed', onclick: () => void edge('malformed') }, 'Server answers μ = p'),
    ),
    edgeOut,
    threatModel({
      attacker: 'The storage server: it chooses what to send back.',
      access: 'The coded blocks, their tags, and each challenge as it arrives.',
      trusted: 'The client’s α and k stay secret; HMAC-SHA-256 behaves as a PRF; the challenge is fresh and unpredictable.',
      success: 'The server gets an answer accepted without the challenged blocks.',
      notShown: 'That blocks nobody asked about are still there (exhibit 04), or that the file can be rebuilt (exhibit 06). One accepted audit covers one random combination.',
    }),
  );
  void render();
}

function auditView(state: ClientState, q: Challenge, response: ServerResponse, r: AuditResult, label: string, altered: number | null, challenged: ReadonlySet<number>): HTMLElement[] {
  const hit = altered !== null && challenged.has(altered);
  const states = Array.from({ length: state.n }, (_, i) => (i === altered ? 'altered' : challenged.has(i) ? 'challenged' : 'kept') as 'altered' | 'challenged' | 'kept');
  return [
    h('p', {}, `Audit of ${label}: ${state.n} blocks, ${q.length} challenged.`),
    blockStrip('au-strip', 'Which blocks were challenged', states),
    stripLegend(['challenged', 'kept', 'altered']),
    h('h3', {}, '1. The client’s challenge'),
    h(
      'div',
      { class: 'table-wrap', role: 'region', 'aria-label': 'The challenge', tabindex: '0' },
      h(
        'table',
        { class: 'kat-table compact', id: 'au-challenge' },
        h('caption', { class: 'sr-caption' }, 'Each challenged block and its weight'),
        h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Block i'), h('th', { scope: 'col' }, 'Weight ν_i'))),
        h('tbody', {}, ...q.map(({ i, nu }) => h('tr', { 'data-row': String(i) }, h('td', {}, String(i)), h('td', {}, h('code', {}, hex32(nu)))))),
      ),
    ),
    h('h3', {}, '2. The server’s response'),
    h('dl', { class: 'readout', id: 'au-response' }, h('dt', {}, 'μ = Σ ν_i·m_i'), h('dd', {}, h('code', { 'data-field': 'mu' }, response.mu)), h('dt', {}, 'σ = Σ ν_i·σ_i'), h('dd', {}, h('code', { 'data-field': 'sigma' }, response.sigma))),
    h('h3', {}, '3. The client’s check'),
    r.rhs !== undefined
      ? h(
          'dl',
          { class: 'readout', id: 'au-sides' },
          h('dt', {}, 'α·μ'), h('dd', {}, h('code', { 'data-field': 'alpha-mu' }, hex32(r.alphaMu!))),
          h('dt', {}, 'Σ ν_i·f_k(i)'), h('dd', {}, h('code', { 'data-field': 'prf-sum' }, hex32(r.prfSum!))),
          h('dt', {}, 'α·μ + Σ ν_i·f_k(i)'), h('dd', {}, h('code', { 'data-field': 'rhs' }, hex32(r.rhs))),
          h('dt', {}, 'σ, as received'), h('dd', {}, h('code', { 'data-field': 'sigma-received' }, hex32(r.sigma!)), r.accepted ? ' — equal ✓' : ' — different ✕'),
        )
      : h('p', {}, r.reason ?? ''),
    checkList('au-checks', r.rows),
    r.accepted
      ? altered === null
        ? verdict('pass', 'ACCEPTED — σ equals α·μ + Σ ν_i·f_k(i): the server answered for every challenged block.')
        : verdict('alarm', `ACCEPTED — AND BLOCK ${altered} WAS ALTERED: this challenge did not name it, so this audit could not notice.`)
      : verdict('fail', hit ? `REJECTED — block ${altered} was challenged, and its changed value no longer matches its tag.` : `REJECTED — ${r.reason}.`),
  ];
}
