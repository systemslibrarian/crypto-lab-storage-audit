import { P } from '../por/field';
import { h, note, panelIntro } from './dom';

/**
 * Shacham–Waters Theorem 4.3: extraction succeeds from a server that answers an
 * ε fraction of audits correctly whenever ε − ω is positive and non-negligible,
 * ω = 1/#B + (ρn)^l / (n − l + 1)^l. Returned as log10 of each term.
 */
export function omega(n: number, rho: number, l: number, bSize: bigint): { log10Weights: number; log10Sampling: number } {
  return { log10Weights: -Math.log10(Number(bSize)), log10Sampling: l * Math.log10((rho * n) / (n - l + 1)) };
}

const pow10 = (x: number): string => `10^${x.toFixed(1)}`;

/** Exhibit 07 — what this lab does not cover, in one panel. */
export function renderLimitsPanel(root: HTMLElement): void {
  const rows = [10, 80, 300].map((l) => ({ l, ...omega(1000, 0.5, l, P - 1n) }));
  root.replaceChildren(
    panelIntro(
      'What is not covered',
      'Everything on this page runs for real, but it is one scheme, one verifier and one simulated server. These are the edges.',
    ),
    h('h3', {}, 'One audit is not retrievability'),
    h('p', {}, 'An accepted audit says the server could produce one random combination of the challenged blocks, today. Retrievability is a statement about the server’s behaviour over many audits: Shacham and Waters prove (Theorem 4.3) that if a server answers a fraction ε of audits correctly, and ε is larger than a small ω, then an extractor that keeps auditing it can recover a fraction ρ of the coded blocks — and the erasure code turns those into the file.'),
    h(
      'div',
      { class: 'table-wrap', role: 'region', 'aria-label': 'The extraction threshold omega', tabindex: '0' },
      h(
        'table',
        { class: 'kat-table compact', id: 'lm-omega' },
        h('caption', {}, 'ω = 1/#B + (ρn)^l / (n − l + 1)^l for n = 1,000 coded blocks, rate ρ = 1/2, weights from Z_p \\ {0}'),
        h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Blocks per audit, l'), h('th', { scope: 'col' }, '1/#B'), h('th', { scope: 'col' }, '(ρn)^l / (n − l + 1)^l'))),
        h('tbody', {}, ...rows.map((r) => h('tr', { 'data-l': String(r.l) }, h('td', {}, String(r.l)), h('td', {}, pow10(r.log10Weights)), h('td', { 'data-field': 'sampling' }, pow10(r.log10Sampling))))),
      ),
    ),
    h('p', { class: 'help' }, 'Computed in the page from the theorem’s formula, as powers of ten. The lab does not run an extractor; exhibit 06 fetches the surviving blocks directly.'),
    h('h3', {}, 'The field size is not a security level'),
    h('p', { id: 'lm-field' }, 'p = 2^127 − 1 fixes how big a block, a tag and a weight are, and bounds the chance that weights cancel (exhibit 04). It is not a security level for the construction. What a cheating server can get away with also depends on HMAC-SHA-256 behaving as a PRF under its 256-bit key, on how many blocks each audit samples against how many are bad, on the extractor’s ω above, and on the client keeping α and k secret. This lab claims no overall security level.'),
    h('h3', {}, 'The client keeps its state; the paper ships it in a file tag'),
    h('p', { id: 'lm-filetag' }, 'In Shacham–Waters §3.2 the server stores a file tag t = n ‖ Enc(k ‖ α) ‖ MAC(n ‖ Enc(k ‖ α)), so a verifier with only its long-term keys can recover the per-file secrets, and the MAC stops the server from changing n or the encrypted keys. This lab keeps n, k and α in the page’s memory instead: there is no file tag to check or forge, and the state is gone when the page closes. The simplification removes a step of the protocol; it does not make the audit equation any different.'),
    h('h3', {}, 'Public verifiability — named, not built here'),
    h('p', {}, 'In this scheme only the client, holding α and k, can check an audit. Shacham and Waters also give a publicly verifiable scheme (their §3.3): tags are BLS signatures, σ_i = (H(i)·u^{m_i})^x on a pairing-friendly curve, and anyone with the public key checks a response with one pairing equation — so a third-party auditor needs no secret. The code marks the place for it: a second implementation of the Verifier interface, tagged “[extension] point”. It is not built here.'),
    h('h3', {}, 'Dynamic data — not covered'),
    h('p', {}, 'The file here is written once. Changing a block would change its position’s meaning in the code and its tag, and an old block and tag would still verify: a server could roll a block back. Schemes for dynamic provable data possession add authenticated data structures to handle updates. None of that is here.'),
    h('h3', {}, 'Non-goals'),
    h(
      'ul',
      { class: 'plain-list', id: 'lm-nongoals' },
      h('li', {}, 'Public verifiability (the BLS scheme): described above, not built.'),
      h('li', {}, 'Dynamic PDP: updates, insertions, deletions, rollback protection.'),
      h('li', {}, 'Real cloud APIs: the server is a module in this page, and nothing leaves your browser.'),
      h('li', {}, 'The encrypted file tag of Shacham–Waters §3.2: the client’s state is kept in page memory instead.'),
      h('li', {}, 'Multi-sector blocks (s > 1), which shrink the tags’ share of storage; this lab uses one sector per block.'),
    ),
    note('caveat', 'Not production software — a teaching demo. Nothing here was audited, and a browser run is an observation, not a proof: “no forged response was accepted in this run” is the most any run here can say.'),
  );
}
