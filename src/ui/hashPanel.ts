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
/** Bytes of a block index in a binary challenge (uint32), as in the PRF input. */
export const INDEX_BYTES = 4;
/** UTF-8 length of a value serialized as JSON: what would actually travel. */
export const jsonBytes = (x: unknown): number => new TextEncoder().encode(JSON.stringify(x)).length;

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
    const rows: { c: number; macBytes: number; swBytes: number; macJson: number; swJson: number; upMac: number; upSw: number; upMacJson: number; upSwJson: number; macOk: boolean; swOk: boolean; challenge: number[] }[] = [];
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
      // Payload: the cryptographic values in fixed binary. As JSON: what this page's server actually returns,
      // and the per-block reply serialized the same way (hex strings in JSON).
      const swBytes = 2 * ELEMENT_BYTES;
      const swJson = jsonBytes(response);
      const macJson = jsonBytes(returned.map(({ i, m, t }) => ({ i, block: hex32(m).slice(2), mac: toHex(t) })));
      // The challenge travels too: the MAC scheme needs only indices, Shacham–Waters an index and a weight each.
      const upMac = q.length * INDEX_BYTES;
      const upSw = q.length * (INDEX_BYTES + ELEMENT_BYTES);
      const upMacJson = jsonBytes(q.map((x) => x.i));
      const upSwJson = jsonBytes(toWire(q));
      const swOk = (await verifier.verify(q, response)).accepted;
      rows.push({ c, macBytes, swBytes, macJson, swJson, upMac, upSw, upMacJson, upSwJson, macOk, swOk, challenge: q.map((x) => x.i) });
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
          h('caption', {}, `Bytes the server sends back for one audit of a ${HASH_N.toLocaleString('en-US')}-block file: the payload in fixed binary, and the same reply as JSON`),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Blocks challenged, c'), h('th', { scope: 'col' }, 'Each block + its MAC'), h('th', { scope: 'col' }, 'One μ + one σ'), h('th', { scope: 'col' }, 'Both verified'))),
          h(
            'tbody',
            {},
            ...rows.map((r) => h('tr', { 'data-c': String(r.c) }, h('td', {}, String(r.c)),
              h('td', {}, h('span', { 'data-field': 'mac-bytes' }, `${r.macBytes.toLocaleString('en-US')} bytes`), ' payload', h('br', {}), h('span', { 'data-field': 'mac-json' }, `${r.macJson.toLocaleString('en-US')} bytes as JSON`)),
              h('td', {}, h('span', { 'data-field': 'sw-bytes' }, `${r.swBytes} bytes`), ' payload', h('br', {}), h('span', { 'data-field': 'sw-json' }, `${r.swJson} bytes as JSON, as sent here`)),
              h('td', {}, r.macOk && r.swOk ? '✓ both' : '✕'))),
            h('tr', { 'data-row': 'download' }, h('td', {}, 'Download it all'), h('td', { colspan: '3', 'data-field': 'download-bytes' }, `${(HASH_N * BLOCK_BYTES).toLocaleString('en-US')} bytes of data blocks, every time`)),
          ),
        ),
      ),
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Challenge sizes', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'hs-upload' },
          h('caption', {}, 'Bytes the client sends: the challenge, which grows with c in both schemes'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Blocks challenged, c'), h('th', { scope: 'col' }, 'Per-block MAC: indices only'), h('th', { scope: 'col' }, 'Shacham–Waters: an index and a weight each'))),
          h('tbody', {}, ...rows.map((r) => h('tr', { 'data-c': String(r.c) }, h('td', {}, String(r.c)),
            h('td', {}, h('span', { 'data-field': 'up-mac' }, `${r.upMac.toLocaleString('en-US')} bytes`), ' payload · ', h('span', { 'data-field': 'up-mac-json' }, `${r.upMacJson.toLocaleString('en-US')} as JSON`)),
            h('td', {}, h('span', { 'data-field': 'up-sw' }, `${r.upSw.toLocaleString('en-US')} bytes`), ' payload · ', h('span', { 'data-field': 'up-sw-json' }, `${r.upSwJson.toLocaleString('en-US')} as JSON, as sent here`))))),
        ),
      ),
      all ? verdict('pass', `BOTH CHECKS PASSED AT EVERY c — the per-block reply grows to ${rows.at(-1)!.macBytes.toLocaleString('en-US')} bytes of payload; the homomorphic one stays at ${2 * ELEMENT_BYTES} bytes of payload (${rows.at(-1)!.swJson} as this page’s JSON). The challenge grows with c either way.`) : verdict('fail', 'A CHECK FAILED.'),
      rawData('hs-raw', 'Both audits as data', { n: HASH_N, macKey: toHex(macKeyBytes), rows, sample }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', all ? 'both-passed' : 'failed');
  });
  root.replaceChildren(
    panelIntro(
      'Why not just hash?',
      'A simpler idea: give every block its own MAC — a keyed hash — and in an audit ask for the challenged blocks and their MACs. That works, and it catches exactly what the homomorphic tags catch. But the client can only check a MAC against the block itself, so every challenged block travels back whole.',
      'Shacham–Waters tags are linear: a weighted sum of tags is the tag of the weighted sum of blocks. So the server sends one μ and one σ — 32 bytes of payload, two 16-byte field elements; 84 bytes as the JSON this page sends — whether 1 block or 300 were challenged. The challenge still grows with c: a weight for every block. A plain hash of the whole file is worse still: to check it, someone has to read and send the whole file, or the client must have stored one answer per future audit in advance.',
    ),
    h('div', { class: 'action-row' }, run),
    out,
    note('info', 'Per-block MAC here: HMAC-SHA-256 on WebCrypto over the block index (4 bytes big-endian) followed by the block (15 bytes). Both schemes run on the same 1,000-block test file and the same challenge at each c; the server does the same reading work in both. “Payload” counts the cryptographic values in fixed binary (a field element is 16 bytes, an index 4); “as JSON” is the serialized size — measured from the actual exchange for Shacham–Waters, and for the per-block MAC from its reply serialized the same way. Framing (HTTP, TLS) is not counted, and this page sends every challenge as an explicit list.'),
    threatModel({
      attacker: 'The storage server, as in exhibit 04.',
      access: 'The blocks and their tags or MACs; each challenge.',
      trusted: 'The client’s keys.',
      success: 'Not an attack exhibit: both schemes are run honestly and compared by the bytes they send.',
      notShown: 'Server work (both read c blocks), client storage (both keep only keys), or security beyond this check. Both catch a single challenged bad block every time; several can cancel in the homomorphic sum only if their weights do (exhibit 04, “Two bad blocks that cancel”).',
    }),
  );
}
