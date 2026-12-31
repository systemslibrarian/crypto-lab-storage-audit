import { BLOCK_BYTES, bigToBytes, ELEMENT_BYTES, hex32, toHex } from '../por/field';
import { PrivateVerifier, toWire } from '../por/audit';
import { webRandom } from '../por/params';
import { prfInput } from '../por/prf';
import { setup } from '../stats/experiment';
import { h, note, panelIntro, rawData, threatModel, verdict } from './dom';

export const HASH_N = 1000;
export const HASH_CS = [1, 10, 100, 300] as const;
/** Bytes in one per-block MAC (HMAC-SHA-256). */
export const MAC_BYTES = 32;

/**
 * The per-block MAC a simpler scheme would store: t_i = HMAC-SHA-256(k_mac, i as
 * 4 bytes big-endian ‖ m_i as 15 bytes big-endian). To check block i the
 * client needs m_i itself back, with t_i.
 */
export async function blockMac(key: CryptoKey, i: number, m: bigint): Promise<Uint8Array> {
  const msg = new Uint8Array(4 + BLOCK_BYTES);
  msg.set(prfInput(i), 0);
  msg.set(bigToBytes(m, BLOCK_BYTES), 4);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
}

/** Exhibit 05 — the same audit, two ways: every challenged block with its own MAC, or one μ and one σ. */
export function renderHashPanel(root: HTMLElement): void {
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'hs-run' }, 'Run both audits');
  const out = h('div', { id: 'hs-out', 'aria-live': 'polite' });
  run.addEventListener('click', async () => {
    run.setAttribute('disabled', '');
    out.setAttribute('aria-busy', 'true');
    const s = await setup(HASH_N, 0, 'drop', webRandom);
    const macKeyBytes = webRandom(32);
    const macKey = await crypto.subtle.importKey('raw', Uint8Array.from(macKeyBytes), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
    const macs = await Promise.all(s.stored.blocks.map((m, i) => blockMac(macKey, i, m)));
    const verifier = new PrivateVerifier(s.state, webRandom, s.prfCache);
    const rows: { c: number; macBytes: number; swBytes: number; macOk: boolean; swOk: boolean; challenge: number[] }[] = [];
    let sample: unknown = null;
    for (const c of HASH_CS) {
      const q = verifier.challenge(c);
      // Per-block MACs: the server returns each challenged block and its MAC; the client recomputes each MAC.
      const returned = q.map(({ i }) => ({ i, m: s.stored.blocks[i], t: macs[i] }));
      const macBytes = returned.length * (BLOCK_BYTES + MAC_BYTES);
      let macOk = true;
      for (const { i, m, t } of returned) macOk &&= await crypto.subtle.verify('HMAC', macKey, Uint8Array.from(t), Uint8Array.from([...prfInput(i), ...bigToBytes(m, BLOCK_BYTES)]));
      // Shacham–Waters: one μ and one σ.
      const response = s.server.respond(toWire(q));
      const swBytes = 2 * ELEMENT_BYTES;
      const swOk = (await verifier.verify(q, response)).accepted;
      rows.push({ c, macBytes, swBytes, macOk, swOk, challenge: q.map((x) => x.i) });
      if (c === 10) sample = { c, returned: returned.map(({ i, m, t }) => ({ i, block: hex32(m).slice(2), mac: toHex(t) })), sw: response };
    }
    run.removeAttribute('disabled');
    out.removeAttribute('aria-busy');
    const all = rows.every((r) => r.macOk && r.swOk);
    out.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Response sizes', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'hs-table' },
          h('caption', {}, `Bytes the server sends back for one audit of a ${HASH_N.toLocaleString('en-US')}-block file`),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Blocks challenged, c'), h('th', { scope: 'col' }, 'Each block + its MAC'), h('th', { scope: 'col' }, 'One μ + one σ'), h('th', { scope: 'col' }, 'Both verified'))),
          h(
            'tbody',
            {},
            ...rows.map((r) => h('tr', { 'data-c': String(r.c) }, h('td', {}, String(r.c)), h('td', { 'data-field': 'mac-bytes' }, `${r.macBytes.toLocaleString('en-US')} bytes`), h('td', { 'data-field': 'sw-bytes' }, `${r.swBytes} bytes`), h('td', {}, r.macOk && r.swOk ? '✓ both' : '✕'))),
            h('tr', { 'data-row': 'download' }, h('td', {}, 'Download it all'), h('td', { colspan: '3', 'data-field': 'download-bytes' }, `${(HASH_N * BLOCK_BYTES).toLocaleString('en-US')} bytes of data blocks, every time`)),
          ),
        ),
      ),
      all ? verdict('pass', `BOTH CHECKS PASSED AT EVERY c — the per-block reply grows to ${rows.at(-1)!.macBytes.toLocaleString('en-US')} bytes; the homomorphic one stays at ${2 * ELEMENT_BYTES}.`) : verdict('fail', 'A CHECK FAILED.'),
      rawData('hs-raw', 'Both audits as data', { n: HASH_N, macKey: toHex(macKeyBytes), rows, sample }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', all ? 'both-passed' : 'failed');
  });
  root.replaceChildren(
    panelIntro(
      'Why not just hash?',
      'A simpler idea: give every block its own MAC — a keyed hash — and in an audit ask for the challenged blocks and their MACs. That works, and it catches exactly what the homomorphic tags catch. But the client can only check a MAC against the block itself, so every challenged block travels back whole.',
      'Shacham–Waters tags are linear: a weighted sum of tags is the tag of the weighted sum of blocks. So the server sends one μ and one σ — 32 bytes — whether 1 block or 300 were challenged. A plain hash of the whole file is worse still: to check it, someone has to read and send the whole file, or the client must have stored one answer per future audit in advance.',
    ),
    h('div', { class: 'action-row' }, run),
    out,
    note('info', 'Per-block MAC here: HMAC-SHA-256 on WebCrypto over the block index (4 bytes big-endian) followed by the block (15 bytes). Both schemes run on the same 1,000-block test file and the same challenge at each c; the server does the same reading work in both.'),
    threatModel({
      attacker: 'The storage server, as in exhibit 04.',
      access: 'The blocks and their tags or MACs; each challenge.',
      trusted: 'The client’s keys.',
      success: 'Not an attack exhibit: both schemes are run honestly and compared by the bytes they send.',
      notShown: 'Server work (both read c blocks), client storage (both keep only keys), or security beyond this check: both catch a bad block exactly when it is challenged.',
    }),
  );
}
