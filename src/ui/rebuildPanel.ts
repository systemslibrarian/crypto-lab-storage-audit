import { hex32, toHex } from '../por/field';
import { prf } from '../por/prf';
import { rsDecode } from '../por/rs';
import { blocksToBytes, sigmaOf } from '../por/tag';
import { StorageServer } from '../server/sim';
import { currentFile, onFileChange } from './store';
import { blockStrip, stripLegend, type BlockState } from './strip';
import { evidenceRetired, h, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

/** Exhibit 06 — lose blocks, then rebuild the file from the rest: what "retrievable" means. */
export function renderRebuildPanel(root: HTMLElement): void {
  const grid = h('div', { class: 'bit-grid rb-grid', id: 'rb-grid', role: 'group', 'aria-label': 'Blocks the server has lost' });
  const alterSel = select('rb-alter', [['none', 'No block altered']], 'none');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'rb-run' }, 'Fetch and rebuild');
  const out = h('div', { id: 'rb-out', 'aria-live': 'polite' });
  const count = h('p', { class: 'help', id: 'rb-count' });
  const lost = new Set<number>();
  let n = 0;
  let k = 0;

  const retire = (): void => {
    if (out.querySelector('.verdict')) out.replaceChildren(evidenceRetired('The lost blocks changed, so the rebuild above was retired. Press Fetch and rebuild.'));
  };
  function drawGrid(): void {
    grid.replaceChildren(
      ...Array.from({ length: n }, (_, i) =>
        h('button', { type: 'button', class: 'bit', id: `rb-blk-${i}`, 'aria-pressed': String(lost.has(i)), 'aria-label': `Block ${i} lost`, onclick: () => { if (lost.has(i)) lost.delete(i); else lost.add(i); drawGrid(); retire(); } }, lost.has(i) ? `✕${i}` : String(i)),
      ),
    );
    count.textContent = `${lost.size} of ${n} blocks lost; ${n - lost.size} kept; ${k} are needed.`;
  }
  async function init(): Promise<void> {
    const { enc } = await currentFile();
    n = enc.state.n;
    k = enc.state.k;
    lost.clear();
    alterSel.replaceChildren(h('option', { value: 'none' }, 'No block altered'), ...Array.from({ length: n }, (_, i) => h('option', { value: String(i) }, `Block ${i} altered (+1), tag kept`)));
    drawGrid();
  }

  async function rebuild(): Promise<void> {
    const { text, enc } = await currentFile();
    const { state, stored } = enc;
    const altered = alterSel.value === 'none' ? null : Number(alterSel.value);
    // A server that lost the chosen blocks, and altered one more if asked.
    const lossy = new StorageServer(stored, { kind: 'drop', blocks: new Set(lost) });
    const fetched = new Map<number, bigint>();
    const rows: { i: number; state: BlockState; tagOk: boolean | null }[] = [];
    for (let i = 0; i < state.n; i++) {
      const got = lossy.block(i);
      if (!got) { rows.push({ i, state: 'lost', tagOk: null }); continue; }
      const m = i === altered ? got.m + 1n : got.m;
      // Treat a block whose tag fails as an erasure: never trust it.
      const tagOk = sigmaOf(state.alpha, m, await prf(state.prfKey, i)) === got.sigma;
      rows.push({ i, state: tagOk ? 'kept' : 'discarded', tagOk });
      if (tagOk) fetched.set(i, m);
    }
    const d = rsDecode(fetched, state.k);
    const bytes = d.ok ? blocksToBytes(d.data, state.fileBytes) : null;
    const rebuilt = bytes ? new TextDecoder().decode(bytes) : null;
    const same = rebuilt === text;
    out.replaceChildren(
      blockStrip('rb-strip', 'What the client got back', rows.map((r) => r.state)),
      stripLegend(['kept', 'lost', 'discarded']),
      h('p', {}, `Kept and checked: ${fetched.size} blocks. Lost: ${lost.size}. Discarded because the tag check failed: ${rows.filter((r) => r.tagOk === false).length}. Needed: ${state.k} of ${state.n}.`),
      d.ok
        ? h('div', { class: 'both-sides', id: 'rb-compare' }, h('p', {}, 'Rebuilt: ', h('code', { 'data-field': 'rebuilt' }, rebuilt ?? '(not valid text)')), h('p', {}, 'Original: ', h('code', { 'data-field': 'original' }, text)), h('p', {}, same ? 'Byte for byte the same ✓' : 'Different ✕'))
        : '',
      d.ok && same
        ? verdict('pass', `REBUILT — ${fetched.size} checked blocks were enough (${state.k} needed); interpolating through ${d.used.length} of them gave back the file byte for byte.`)
        : verdict('fail', d.ok ? 'REBUILT WRONGLY — the interpolated file differs.' : `CANNOT REBUILD — only ${d.have} trustworthy blocks survive and ${d.need} are needed. With fewer than k points, the polynomial — and the file — is not determined. The file is lost.`),
      rawData('rb-raw', 'The rebuild as data', { k: state.k, n: state.n, fileBytes: state.fileBytes, alpha: hex32(state.alpha), prfKey: toHex(state.prfKey), blocks: stored.blocks.map(hex32), tags: stored.tags.map(hex32), lost: [...lost].sort((a, b) => a - b), altered, used: d.ok ? d.used : [], rebuilt: bytes ? toHex(bytes) : null }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', d.ok && same ? 'rebuilt' : d.ok ? 'wrong' : 'too-few');
  }

  const setLost = (xs: number[]): void => { lost.clear(); xs.forEach((x) => lost.add(x)); drawGrid(); retire(); };
  alterSel.addEventListener('change', retire);
  run.addEventListener('click', () => void rebuild());
  onFileChange(() => { void init(); if (out.querySelector('.verdict')) out.replaceChildren(evidenceRetired('Exhibit 02 encoded a new file, so this rebuild of the old one was retired.')); });

  root.replaceChildren(
    panelIntro(
      'Reconstruction',
      'Audits only sample. A server that quietly lost one block in a thousand passes most of them (exhibit 04). That is why the file was erasure-coded before it was stored: it can lose up to half of its coded blocks and still come back whole.',
      'Mark blocks as lost, then fetch the rest. The client checks every block it receives against its tag and throws away any that fail — an altered block becomes a missing one. Then it fits the polynomial of degree < k through the blocks that are left and reads the file off it.',
    ),
    h(
      'fieldset',
      { class: 'controls' },
      h('legend', {}, 'Blocks lost by the server (press to toggle)'),
      grid,
      count,
      h(
        'div',
        { class: 'action-row' },
        h('button', { type: 'button', class: 'btn btn-ghost', id: 'rb-fixture', onclick: () => setLost(Array.from({ length: k }, (_, j) => 2 * j)) }, 'Lose every even-numbered block (half)'),
        h('button', { type: 'button', class: 'btn btn-ghost', id: 'rb-more', onclick: () => { const next = Array.from({ length: n }, (_, i) => i).find((i) => !lost.has(i)); if (next !== undefined) setLost([...lost, next]); } }, 'Lose one more'),
        h('button', { type: 'button', class: 'btn btn-ghost', id: 'rb-clear', onclick: () => setLost([]) }, 'Lose nothing'),
      ),
      h('div', { class: 'control' }, h('label', { for: 'rb-alter' }, 'Also alter a block'), selectWrap(alterSel)),
      h('div', { class: 'action-row' }, run),
    ),
    out,
    threatModel({
      attacker: 'The storage server: it loses or changes blocks.',
      access: 'Every coded block and tag.',
      trusted: 'The client’s α and k, used to check each returned block; the code’s rate, 1/2.',
      success: 'For the client: the original file, byte for byte.',
      notShown: 'Extraction from a server that only answers audits; this exhibit fetches blocks directly. Shacham and Waters prove an extractor exists for a server that answers enough audits correctly (exhibit 07).',
    }),
  );
  void init();
}
