/** Block strips: every block's state by glyph + words + colour, never colour alone. */
import { h } from './dom';

export type BlockState = 'data' | 'parity' | 'kept' | 'lost' | 'altered' | 'discarded' | 'challenged';

const GLYPH: Record<BlockState, string> = { data: '■', parity: '◆', kept: '✓', lost: '✕', altered: '≠', discarded: '⊘', challenged: '?' };
const WORD: Record<BlockState, string> = { data: 'data', parity: 'parity', kept: 'kept', lost: 'lost', altered: 'altered', discarded: 'discarded', challenged: 'asked' };

/** A strip of at most a few dozen blocks: one cell per block. */
export function blockStrip(id: string, label: string, states: readonly BlockState[]): HTMLElement {
  return h(
    'ol',
    { class: 'block-strip', id, role: 'list', 'aria-label': label },
    ...states.map((s, i) =>
      h(
        'li',
        { class: `blk blk-${s}`, 'data-block': String(i), 'data-state': s },
        h('span', { class: 'blk-glyph', 'aria-hidden': 'true' }, GLYPH[s]),
        h('span', { class: 'blk-num' }, `#${i}`),
        h('span', { class: 'blk-word' }, WORD[s]),
      ),
    ),
  );
}

/** A legend for the glyphs used. */
export function stripLegend(states: readonly BlockState[]): HTMLElement {
  return h(
    'ul',
    { class: 'strip-legend', role: 'list', 'aria-label': 'Key to the block strip' },
    ...states.map((s) => h('li', { class: `legend-item legend-${s}`, 'data-state': s }, h('span', { class: 'blk-glyph', 'aria-hidden': 'true' }, GLYPH[s]), ` ${WORD[s]}`)),
  );
}

/**
 * A large file (hundreds or thousands of blocks) as a picture plus its text
 * equivalent: the picture is decorative (aria-hidden), the list says it all.
 */
export function bigStrip(id: string, n: number, marked: readonly number[], word: string): HTMLElement {
  const cols = n <= 100 ? 20 : 50;
  const rows = Math.ceil(n / cols);
  const cell = 9;
  const set = new Set(marked);
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', `0 0 ${cols * cell} ${rows * cell}`);
  svg.setAttribute('class', 'big-strip');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  if (n <= 2000) {
    for (let i = 0; i < n; i++) {
      const r = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
      r.setAttribute('x', String((i % cols) * cell + 1));
      r.setAttribute('y', String(Math.floor(i / cols) * cell + 1));
      r.setAttribute('width', String(cell - 2));
      r.setAttribute('height', String(cell - 2));
      r.setAttribute('class', set.has(i) ? 'cell-bad' : 'cell-ok');
      svg.append(r);
      if (set.has(i)) {
        const x = document.createElementNS('http://www.w3.org/2000/svg', 'path');
        const x0 = (i % cols) * cell + 1;
        const y0 = Math.floor(i / cols) * cell + 1;
        x.setAttribute('d', `M${x0} ${y0}l${cell - 2} ${cell - 2}M${x0 + cell - 2} ${y0}l${2 - cell} ${cell - 2}`);
        x.setAttribute('class', 'cell-x');
        svg.append(x);
      }
    }
  }
  const shown = marked.slice(0, 40);
  return h(
    'div',
    { class: 'big-strip-wrap', id },
    n <= 2000 ? svg : null,
    h(
      'p',
      { class: 'big-strip-list', 'data-marked': marked.join(' ') },
      marked.length === 0
        ? `All ${n.toLocaleString('en-US')} blocks kept: none ${word}.`
        : `${marked.length.toLocaleString('en-US')} of ${n.toLocaleString('en-US')} blocks ${word} (marked ✕ in the picture): ${shown.map((i) => `✕ #${i}`).join(', ')}${marked.length > shown.length ? `, and ${marked.length - shown.length} more` : ''}.`,
    ),
  );
}
