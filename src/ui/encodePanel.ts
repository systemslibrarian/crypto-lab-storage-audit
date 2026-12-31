import { hex32, mul, P, toHex } from '../por/field';
import { prf } from '../por/prf';
import { sigmaOf } from '../por/tag';
import { DEFAULT_TEXT, MAX_BYTES, setFile } from './store';
import { blockStrip, stripLegend } from './strip';
import { evidenceRetired, h, note, panelIntro, rawData, verdict } from './dom';

/** Exhibit 02 — file → Reed–Solomon → blocks → tags; what the client keeps. */
export function renderEncodePanel(root: HTMLElement): void {
  const text = h('textarea', { id: 'en-text', class: 'msg-input', rows: '3', maxlength: String(MAX_BYTES), spellcheck: 'false', 'aria-describedby': 'en-text-help' }, DEFAULT_TEXT) as HTMLTextAreaElement;
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'en-run' }, 'Encode and tag');
  const out = h('div', { id: 'en-out', 'aria-live': 'polite' });
  let generation = 0;
  let shown = DEFAULT_TEXT;

  async function render(): Promise<void> {
    const value = text.value;
    const bytes = new TextEncoder().encode(value);
    const mine = ++generation;
    if (bytes.length === 0 || bytes.length > MAX_BYTES) {
      out.replaceChildren(verdict('fail', bytes.length === 0 ? 'REFUSED — an empty file has nothing to store. Type at least one character.' : `REFUSED — ${bytes.length} bytes; this exhibit takes at most ${MAX_BYTES}.`));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    out.setAttribute('aria-busy', 'true');
    const { enc } = await setFile(value);
    if (mine !== generation) return;
    out.removeAttribute('aria-busy');
    shown = value;
    const { state, stored, data } = enc;
    const f0 = await prf(state.prfKey, 0);
    const recomputed = sigmaOf(state.alpha, stored.blocks[0], f0);
    out.replaceChildren(
      verdict('pass', `ENCODED — ${bytes.length} bytes became ${state.k} data blocks, the code added ${state.n - state.k} parity blocks, and every one of the ${state.n} blocks has a tag.`),
      h('h3', {}, 'The coded file'),
      blockStrip('en-strip', 'The coded file, block by block', stored.blocks.map((_, i) => (i < state.k ? 'data' : 'parity'))),
      stripLegend(['data', 'parity']),
      h('p', { class: 'help' }, `Rate ρ = ${state.k}/${state.n} = 1/2: any ${state.k} of the ${state.n} blocks rebuild the file (exhibit 06). Data blocks hold 15 bytes each; parity blocks are full elements of Z_p, up to 127 bits.`),
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Blocks and tags', tabindex: '0' },
        h(
          'table',
          { class: 'kat-table compact', id: 'en-table' },
          h('caption', { class: 'sr-caption' }, 'Each coded block, its evaluation point, its value and its tag'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'i'), h('th', { scope: 'col' }, 'Kind'), h('th', { scope: 'col' }, 'x'), h('th', { scope: 'col' }, 'Block m_i'), h('th', { scope: 'col' }, 'Tag σ_i = α·m_i + f_k(i)'))),
          h('tbody', {}, ...stored.blocks.map((m, i) => h('tr', { 'data-row': String(i) }, h('td', {}, String(i)), h('td', {}, i < state.k ? 'data' : 'parity'), h('td', {}, String(i + 1)), h('td', {}, h('code', {}, hex32(m))), h('td', {}, h('code', {}, hex32(stored.tags[i])))))),
        ),
      ),
      h('h3', {}, 'One tag, computed in front of you'),
      h(
        'div',
        { class: 'both-sides', id: 'en-tag0' },
        h('p', {}, 'f_k(0) = HMAC-SHA-256(k, 00 00 00 00) mod p = ', h('code', { 'data-field': 'f0' }, hex32(f0))),
        h('p', {}, 'α·m_0 mod p = ', h('code', { 'data-field': 'am0' }, hex32(mul(state.alpha, stored.blocks[0])))),
        h('p', {}, 'α·m_0 + f_k(0) mod p = ', h('code', { 'data-field': 'sum' }, hex32(recomputed)), recomputed === stored.tags[0] ? ' = σ_0 ✓' : ' ≠ σ_0 ✕'),
      ),
      h('h3', {}, 'What each side keeps'),
      h(
        'div',
        { class: 'sig-pair' },
        h(
          'section',
          { class: 'sig-card', 'aria-label': 'The client keeps' },
          h('h4', {}, 'The client keeps (secret)'),
          h(
            'dl',
            { class: 'readout', id: 'en-state' },
            h('dt', {}, 'α'), h('dd', {}, h('code', { 'data-field': 'alpha' }, hex32(state.alpha))),
            h('dt', {}, 'PRF key k'), h('dd', {}, h('code', { 'data-field': 'prf-key' }, toHex(state.prfKey))),
            h('dt', {}, 'Blocks n'), h('dd', { 'data-field': 'n' }, String(state.n)),
            h('dt', {}, 'Data blocks k, rate'), h('dd', { 'data-field': 'k' }, `${state.k}, rate 1/2`),
            h('dt', {}, 'Field'), h('dd', {}, `p = 2^127 − 1 = ${P}`),
            h('dt', {}, 'Evaluation points'), h('dd', {}, `x = 1 … ${state.n} (block i at x = i + 1; data at 1 … ${state.k})`),
            h('dt', {}, 'File length, id'), h('dd', {}, `${state.fileBytes} bytes, file ${state.fileId}`),
          ),
        ),
        h(
          'section',
          { class: 'sig-card', 'aria-label': 'The server keeps' },
          h('h4', {}, 'The server keeps'),
          h('p', {}, `The ${state.n} coded blocks and their ${state.n} tags — twice the file’s size before coding, and again for the tags. Nothing else: not α, not k.`),
          h('p', { class: 'help' }, 'Shacham and Waters let the server hold the client’s state too, encrypted and MACed inside a file tag. This lab keeps it in the page’s memory, for this visit only.'),
        ),
      ),
      rawData('en-raw', 'The encoding as data', {
        text: value,
        bytes: toHex(bytes),
        k: state.k,
        n: state.n,
        alpha: hex32(state.alpha),
        prfKey: toHex(state.prfKey),
        data: data.map(hex32),
        blocks: stored.blocks.map(hex32),
        tags: stored.tags.map(hex32),
      }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', 'encoded');
  }

  text.addEventListener('input', () => {
    if (text.value === shown) return;
    if (out.querySelector('[data-verdict="encoded"]')) out.replaceChildren(evidenceRetired('The text changed: the blocks and tags above were for the old file, so they were retired. Press Encode and tag.'));
  });
  run.addEventListener('click', () => void render());
  root.replaceChildren(
    panelIntro(
      'Encode and tag',
      'Before handing the file over, the client does three things. It erasure-codes the file, so that half of the blocks are enough to rebuild it. It picks two secrets for this file: a number α and a key k for a pseudorandom function. And it computes a tag for every block — the block times α, plus the PRF of the block’s position.',
      'Type a short file. The page splits it into 15-byte blocks, adds as many parity blocks with a Reed–Solomon code over Z_p, and tags all of them with HMAC-SHA-256 on WebCrypto.',
    ),
    h(
      'div',
      { class: 'controls' },
      h('div', { class: 'control' }, h('label', { for: 'en-text' }, 'The file'), text, h('p', { class: 'help', id: 'en-text-help' }, `UTF-8 text, 1 to ${MAX_BYTES} bytes. Exhibits 03 and 06 use whichever file was encoded here last.`)),
      h('div', { class: 'action-row' }, run),
    ),
    out,
    note('info', 'Encodings: a data block is 15 bytes read big-endian (always below p); a field element is 16 bytes big-endian, printed as 32 hex digits; the PRF input for block i is i as 4 bytes big-endian.'),
  );
  void render();
}
