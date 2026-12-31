import { h, note, panelIntro } from './dom';

/** Exhibit 01 — the problem, in plain words, before any number. */
export function renderProblemPanel(root: HTMLElement): void {
  const row = (how: string, sent: string, catches: string, key: string): HTMLElement =>
    h('tr', { 'data-row': key }, h('th', { scope: 'row' }, how), h('td', {}, sent), h('td', {}, catches));
  root.replaceChildren(
    panelIntro(
      'The problem',
      'You hand a large file to a storage company and delete your own copy. Months later, is it still there — all of it? Asking the company is no proof: a server that lost a disk, or quietly threw away files nobody reads, has every reason to say yes.',
      'Downloading the whole file every time would settle it, but it costs as much as the file. A proof of retrievability settles it with a short exchange: you ask about a few blocks chosen at random, the server answers with two numbers, and you check them with a secret only you hold. If the answers keep checking out, the file can be rebuilt from the server.',
      'This lab builds that exchange — the Shacham–Waters private-key scheme — and shows what it does and does not tell you.',
    ),
    h('h3', {}, 'Four ways to check a stored file'),
    h(
      'div',
      { class: 'table-wrap', role: 'region', 'aria-label': 'Four ways to check a stored file', tabindex: '0' },
      h(
        'table',
        { class: 'compare-table', id: 'pb-table' },
        h('caption', { class: 'sr-caption' }, 'Ways to check a stored file, what the server sends back, and what each catches'),
        h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'How'), h('th', { scope: 'col' }, 'What the server sends'), h('th', { scope: 'col' }, 'What it catches'))),
        h(
          'tbody',
          {},
          row('Download everything', 'The whole file', 'Any loss — at the cost of the whole file, every time', 'download'),
          row('Ask for random blocks, each with its own tag', 'Every challenged block and its tag', 'A loss among the blocks asked for; the reply grows with the number asked (exhibit 05)', 'per-block'),
          row('Ask for one combination of random blocks', 'One μ and one σ', 'The same, in a reply of fixed size (exhibits 03 and 04)', 'combination'),
          row('Erasure-code first, then ask for random blocks', 'One μ and one σ', 'A loss too small for sampling to notice no longer matters: the file can be rebuilt (exhibit 06)', 'coded'),
        ),
      ),
    ),
    note('info', 'Words used below. A ', h('strong', {}, 'block'), ' is a fixed-size piece of the file, read as a number. A ', h('strong', {}, 'tag'), ' is a short value the client computes for each block with its secret, and the server stores beside it. A ', h('strong', {}, 'challenge'), ' is the client’s list of blocks to answer for. ', h('strong', {}, 'Z_p'), ' is arithmetic modulo a prime p: every block, tag and answer is a number below p = 2^127 − 1.'),
    note('caveat', 'Not production software — a teaching demo. It runs the real mechanism in your browser; the server is simulated in the page.'),
  );
}
