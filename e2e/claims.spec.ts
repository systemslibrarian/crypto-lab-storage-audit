import { createHash, createHmac } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * Every exhibit publishes its evidence as JSON. This file recomputes the
 * Reed–Solomon parity by solving for the polynomial's coefficients (the page
 * uses Lagrange evaluation), every tag and every PRF value with node:crypto's
 * HMAC, every μ and σ from the published blocks, and the detection
 * probability with exact BigInt binomials.
 */
const P = (1n << 127n) - 1n;
const mod = (x: bigint): bigint => ((x % P) + P) % P;
const H = (x: string): bigint => BigInt(`0x${x}`);
const hex32 = (x: bigint): string => x.toString(16).padStart(32, '0');
const powm = (a: bigint, e: bigint): bigint => { let r = 1n, b = mod(a), k = e; while (k > 0n) { if (k & 1n) r = (r * b) % P; b = (b * b) % P; k >>= 1n; } return r; };
const inv = (a: bigint): bigint => powm(a, P - 2n);
const f = (keyHex: string, i: number): bigint => { const b = Buffer.alloc(4); b.writeUInt32BE(i); return BigInt(`0x${createHmac('sha256', Buffer.from(keyHex, 'hex')).update(b).digest('hex')}`) % P; };
const testBlock = (i: number): bigint => BigInt(`0x${createHash('sha256').update(`block${i}`).digest('hex').slice(0, 30)}`);
/** Coefficients a_0 … a_{k−1} of the polynomial through (x_j, y_j), by Gauss–Jordan elimination on the Vandermonde system. */
function coefficients(xs: bigint[], ys: bigint[]): bigint[] {
  const k = xs.length;
  const m = xs.map((x, r) => [...Array.from({ length: k }, (_, c) => powm(x, BigInt(c))), mod(ys[r])]);
  for (let c = 0; c < k; c++) {
    const piv = m.findIndex((row, r) => r >= c && row[c] !== 0n);
    [m[c], m[piv]] = [m[piv], m[c]];
    const iv = inv(m[c][c]);
    m[c] = m[c].map((v) => mod(v * iv));
    for (let r = 0; r < k; r++) if (r !== c && m[r][c] !== 0n) { const t = m[r][c]; m[r] = m[r].map((v, j) => mod(v - t * m[c][j])); }
  }
  return m.map((row) => row[k]);
}
const evalAt = (a: bigint[], x: bigint): bigint => a.reduceRight((acc, c) => mod(acc * x + c), 0n);
const binom = (n: number, k: number): bigint => { let r = 1n; for (let i = 0; i < k; i++) r = (r * BigInt(n - i)) / BigInt(i + 1); return r; };
const exact = (n: number, d: number, c: number): number => 1 - Number((binom(n - d, c) * 10n ** 18n) / binom(n, c)) / 1e18;
const wilson = (k: number, n: number): [number, number] => { const z = 1.96, p = k / n, d = 1 + (z * z) / n, c = p + (z * z) / (2 * n), r = z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n)); return [Math.max(0, (c - r) / d), Math.min(1, (c + r) / d)]; };

async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}
type Wire = { i: number; nu: string }[];
/** μ and σ from the blocks and tags a server actually holds (null = lost, counted as 0). */
const respond = (q: Wire, blocks: (bigint | null)[], tags: (bigint | null)[]): { mu: string; sigma: string } => ({
  mu: hex32(mod(q.reduce((a, { i, nu }) => a + H(nu) * (blocks[i] ?? 0n), 0n))),
  sigma: hex32(mod(q.reduce((a, { i, nu }) => a + H(nu) * (tags[i] ?? 0n), 0n))),
});
const verifies = (q: Wire, r: { mu: string; sigma: string }, alpha: string, key: string): boolean =>
  H(r.sigma) === mod(H(alpha) * H(r.mu) + q.reduce((a, { i, nu }) => a + H(nu) * f(key, i), 0n));

test.describe('displayed claims', () => {
  test('encode and tag: every data block, parity block and tag re-derived outside the page; edits retire the encoding; a no-op does not', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Encode and tag/);
    type Data = { text: string; bytes: string; k: number; n: number; alpha: string; prfKey: string; data: string[]; blocks: string[]; tags: string[] };
    const check = async (): Promise<Data> => {
      await expect(page.locator('#en-out .verdict[data-verdict="encoded"]')).toBeVisible();
      const d = await raw<Data>(page, 'en-raw');
      const bytes = Buffer.from(d.bytes, 'hex');
      expect(bytes.toString('utf8')).toBe(d.text);
      expect(d.k).toBe(Math.ceil(bytes.length / 15));
      expect(d.n).toBe(2 * d.k);
      // Data blocks: 15-byte big-endian chunks, the last zero-padded.
      const padded = Buffer.concat([bytes, Buffer.alloc(15 * d.k - bytes.length)]);
      const data = Array.from({ length: d.k }, (_, j) => BigInt(`0x${padded.subarray(15 * j, 15 * j + 15).toString('hex')}`));
      expect(d.data.map(H)).toEqual(data);
      // Parity: the polynomial through (1, d_0) … (k, d_{k−1}), evaluated at k + 1 … 2k.
      const a = coefficients(data.map((_, j) => BigInt(j + 1)), data);
      expect(d.blocks.map(H)).toEqual(Array.from({ length: d.n }, (_, i) => evalAt(a, BigInt(i + 1))));
      // Tags: σ_i = α·m_i + HMAC-SHA-256(k, uint32be(i)) mod p.
      d.blocks.forEach((m, i) => expect(H(d.tags[i]), `tag ${i}`).toBe(mod(H(d.alpha) * H(m) + f(d.prfKey, i))));
      await expect(page.locator('#en-tag0 [data-field="f0"]')).toHaveText(hex32(f(d.prfKey, 0)));
      await expect(page.locator('#en-state [data-field="alpha"]')).toHaveText(d.alpha);
      await expect(page.locator('#en-strip [data-state="parity"]')).toHaveCount(d.n - d.k);
      return d;
    };
    const first = await check();
    expect(first.text).toBe('Meet at the north reading room at noon. Bring the ledger and the spare key.');
    // No-op: an input event with the same text keeps the evidence.
    await page.locator('#en-text').dispatchEvent('input');
    await expect(page.locator('#en-out .verdict[data-verdict="encoded"]')).toBeVisible();
    // Retirement: a real edit retires it and says so.
    await page.locator('#en-text').fill('ab');
    await expect(page.locator('#en-out .verdict')).toHaveCount(0);
    await expect(page.locator('#en-out .evidence-retired')).toContainText('retired');
    await page.locator('#en-run').click();
    await expect.poll(async () => (await raw<Data>(page, 'en-raw')).text).toBe('ab');
    const second = await check();
    expect(second.k).toBe(1);
    expect(second.alpha).not.toBe(first.alpha);
    await page.locator('#en-text').fill('');
    await page.locator('#en-run').click();
    await expect(page.locator('#en-out .verdict[data-verdict="refused-input"]')).toContainText('empty file');
  });

  test('the brief’s fixed audit: KAT A and B on the page, re-derived with node:crypto', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /An honest audit/);
    await page.locator('#au-file').selectOption('kat');
    await page.locator('#au-run').click();
    await expect(page.locator('#au-out .verdict[data-verdict="accepted"]')).toBeVisible();
    type Data = { file: string; alpha: string; prfKey: string; blocks: string[]; tags: string[]; challenge: Wire; response: { mu: string; sigma: string }; accepted: boolean };
    const d = await raw<Data>(page, 'au-raw');
    expect(d.file).toBe('kat');
    // The brief's conventions, rebuilt here.
    expect(d.alpha).toBe('75bee643bd33f91779b44631ab5812d3');
    expect(H(d.alpha)).toBe(BigInt(`0x${createHash('sha256').update('alpha').digest('hex')}`) % P);
    expect(Buffer.from(d.prfKey, 'hex').toString('ascii')).toBe('storage-audit-prf-key');
    expect(d.blocks.map(H)).toEqual(Array.from({ length: 8 }, (_, i) => testBlock(i)));
    // A: the brief's m_0 and σ_0.
    expect(H(d.blocks[0])).toBe(0x3da2892d37823d9298e1d5011d7dcfn);
    expect(H(d.tags[0])).toBe(0x20e95a8834625d2115045c222a45b27en);
    // B: the brief's challenge, μ and σ.
    expect(d.challenge.map(({ i, nu }) => [i, H(nu)])).toEqual([[1, 3n], [4, 7n], [6, 11n]]);
    expect(H(d.response.mu)).toBe(0x8f1e557731a74dcd68d9d7590e6319an);
    expect(H(d.response.sigma)).toBe(0x2a4d0e80942bb2dd7c44f4c0381616fbn);
    expect(d.response).toEqual(respond(d.challenge, d.blocks.map(H), d.tags.map(H)));
    expect(verifies(d.challenge, d.response, d.alpha, d.prfKey)).toBe(true);
    await expect(page.locator('#au-sides [data-field="rhs"]')).toHaveText(d.response.sigma);
    await expect(page.locator('#au-sides [data-field="prf-sum"]')).toHaveText(hex32(mod(3n * f(d.prfKey, 1) + 7n * f(d.prfKey, 4) + 11n * f(d.prfKey, 6))));
  });

  test('an honest audit of exhibit 02’s file: μ and σ re-derived from the published blocks and tags, and the equation re-checked', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /An honest audit/);
    await expect(page.locator('#au-out .verdict[data-verdict="accepted"]')).toBeVisible();
    for (const c of ['3', '10']) {
      await page.locator('#au-c').fill(c);
      await page.locator('#au-run').click();
      await expect(page.locator('#au-out .verdict[data-verdict="accepted"]')).toBeVisible();
      type Data = { n: number; alpha: string; prfKey: string; blocks: string[]; tags: string[]; challenge: Wire; response: { mu: string; sigma: string } };
      const d = await raw<Data>(page, 'au-raw');
      expect(d.challenge).toHaveLength(Number(c));
      expect(new Set(d.challenge.map((x) => x.i)).size).toBe(Number(c));
      d.blocks.forEach((m, i) => expect(H(d.tags[i])).toBe(mod(H(d.alpha) * H(m) + f(d.prfKey, i))));
      expect(d.response).toEqual(respond(d.challenge, d.blocks.map(H), d.tags.map(H)));
      expect(verifies(d.challenge, d.response, d.alpha, d.prfKey)).toBe(true);
      await expect(page.locator('#au-response [data-field="mu"]')).toHaveText(d.response.mu);
      await expect(page.locator('#au-strip [data-state="challenged"]')).toHaveCount(Number(c));
    }
  });

  test('check C: an altered challenged block is rejected; an altered unchallenged block is accepted, and the page says so', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /An honest audit/);
    await page.locator('#au-file').selectOption('kat');
    type Data = { blocks: string[]; tags: string[]; alpha: string; prfKey: string; altered: number; challenge: Wire; response: { mu: string; sigma: string } };
    for (const [block, verdictKey] of [[4, 'rejected'], [1, 'rejected'], [2, 'accepted-altered-unchallenged'], [7, 'accepted-altered-unchallenged']] as const) {
      await page.locator('#au-alter').selectOption(String(block));
      await page.locator('#au-run').click();
      await expect(page.locator(`#au-out .verdict[data-verdict="${verdictKey}"]`)).toBeVisible();
      const d = await raw<Data>(page, 'au-raw');
      expect(d.altered).toBe(block);
      const held = d.blocks.map((m, i) => (i === block ? mod(H(m) + 1n) : H(m)));
      expect(d.response).toEqual(respond(d.challenge, held, d.tags.map(H)));
      expect(verifies(d.challenge, d.response, d.alpha, d.prfKey)).toBe(verdictKey !== 'rejected');
      if (verdictKey !== 'rejected') await expect(page.locator('#au-out .verdict')).toContainText(`BLOCK ${block} WAS ALTERED`);
    }
  });

  test('FAIL-CLOSED: challenge size 0, an index past the end and μ = p are each refused and named', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /An honest audit/);
    await page.locator('#au-c').fill('0');
    await page.locator('#au-run').click();
    await expect(page.locator('#au-out .verdict[data-verdict="refused-size"]')).toContainText('challenge size 0 is refused');
    await page.locator('#au-zero').click();
    await expect(page.locator('#au-edge-out .verdict[data-verdict="refused-size"]')).toContainText('Messages sent to the server: 0');
    await page.locator('#au-range').click();
    await expect(page.locator('#au-edge-out .verdict[data-verdict="refused-range"]')).toContainText('Every challenged index must be a whole number from 0 to n − 1. Messages sent to the server: 0');
    await page.locator('#au-malformed').click();
    await expect(page.locator('#au-edge-out .verdict[data-verdict="malformed"]')).toContainText('Malformed response');
    await expect(page.locator('#au-edge-checks [data-check="parse"]')).toHaveAttribute('data-ok', 'false');
    await expect(page.locator('#au-edge-checks [data-check="equation"]')).toHaveCount(0);
  });

  test('a cheating server: in the run every miss passed and every hit was rejected, hits and rejections counted apart, the first exchange re-checks, and the displayed rates, interval and formulas are recomputed', async ({ page }) => {
    test.setTimeout(180_000);
    await boot(page, 'dark');
    await openTab(page, /A cheating server/);
    // Before any run: the brief's check D, n = 1,000, d = 10, c = 300.
    await expect(page.locator('#cs-formula-values [data-field="exact"]')).toHaveText(exact(1000, 10, 300).toFixed(5));
    await expect(page.locator('#cs-formula-values [data-field="exact"]')).toHaveText('0.97230');
    await expect(page.locator('#cs-formula-values [data-field="approx"]')).toContainText('0.95096');
    // Review S1: rejection = hit − ε, ε ≤ P(h ≥ 2)/(p − 1). P(h ≥ 2) by BigInt binomials, a separate route
    // from the page's float product; 0.852019074595 also from the separate Python script.
    const ge2 = (n: number, d: number, c: number): number => {
      const all = binom(n, c);
      return Number(((all - binom(n - d, c) - BigInt(d) * binom(n - d, c - 1)) * 10n ** 18n) / all) / 1e18;
    };
    expect(ge2(1000, 10, 300)).toBeCloseTo(0.852019074595, 11);
    const rej = page.locator('#cs-formula-values [data-field="reject"]');
    await expect(rej).toContainText('0.85202 / (p − 1) ≈ 5.0 × 10⁻³⁹');
    expect(Number(await rej.getAttribute('data-eps-max')) / (ge2(1000, 10, 300) / Number(P - 1n))).toBeCloseTo(1, 9);
    await page.locator('#cs-c').fill('10');
    await page.locator('#cs-d').fill('1');
    await expect(page.locator('#cs-formula-values [data-field="exact"]')).toHaveText('0.01000');
    await expect(rej).toContainText('equal to the hit probability');
    await expect(rej).toHaveAttribute('data-eps-max', '0');
    for (const mode of ['drop', 'alter'] as const) {
      await page.locator('#cs-n').selectOption('100');
      await page.locator('#cs-d').fill('5');
      await page.locator('#cs-c').fill('20');
      await page.locator('#cs-mode').selectOption(mode);
      await page.locator('#cs-audits').selectOption('100');
      await page.locator('#cs-run').click();
      await expect(page.locator('#cs-status')).toHaveAttribute('data-state', 'complete', { timeout: 120_000 });
      type Data = { n: number; d: number; c: number; audits: number; mode: string; completed: boolean; corrupted: number[]; alpha: string; prfKey: string; records: { hits: number; accepted: boolean }[]; first: { challenge: Wire; response: { mu: string; sigma: string } } };
      const d = await raw<Data>(page, 'cs-raw');
      expect(d).toMatchObject({ n: 100, d: 5, c: 20, audits: 100, mode, completed: true });
      expect(d.corrupted).toHaveLength(5);
      expect(d.records).toHaveLength(100);
      for (const r of d.records) expect(r.accepted).toBe(r.hits === 0);
      // The first exchange, recomputed from scratch: the test file, fresh tags, the server's losses.
      const blocks = Array.from({ length: 100 }, (_, i) => testBlock(i));
      const tags = blocks.map((m, i) => mod(H(d.alpha) * m + f(d.prfKey, i)));
      const bad = new Set(d.corrupted);
      const held = blocks.map((m, i) => (bad.has(i) ? (mode === 'drop' ? null : mod(m + 1n)) : m));
      const heldTags = tags.map((s, i) => (bad.has(i) && mode === 'drop' ? null : s));
      expect(d.first.response).toEqual(respond(d.first.challenge, held, heldTags));
      const hits = d.first.challenge.filter(({ i }) => bad.has(i)).length;
      expect(d.records[0].hits).toBe(hits);
      expect(verifies(d.first.challenge, d.first.response, d.alpha, d.prfKey)).toBe(hits === 0);
      // The displayed numbers.
      const detected = d.records.filter((r) => !r.accepted).length;
      const hitCount = d.records.filter((r) => r.hits > 0).length;
      await expect(page.locator('#cs-measured [data-field="hits"]')).toHaveText(String(hitCount));
      await expect(page.locator('#cs-measured [data-field="hit-rate"]')).toHaveText((hitCount / 100).toFixed(5));
      await expect(page.locator('#cs-measured [data-field="hit-accepted"]')).toContainText(`${d.records.filter((r) => r.hits > 0 && r.accepted).length} — `);
      await expect(page.locator('#cs-measured [data-field="miss-rejected"]')).toHaveText('0 (an honest answer always verifies)');
      await expect(page.locator('#cs-measured [data-field="detected"]')).toHaveText(String(detected));
      await expect(page.locator('#cs-measured [data-field="rate"]')).toHaveText((detected / 100).toFixed(5));
      const [lo, hi] = wilson(detected, 100);
      await expect(page.locator('#cs-measured [data-field="ci"]')).toHaveText(`${lo.toFixed(5)} to ${hi.toFixed(5)}`);
      await expect(page.locator('#cs-formula-values [data-field="exact"]')).toHaveText(exact(100, 5, 20).toFixed(5));
      await expect(page.locator('#cs-plot-table tr[data-c="20"] td').nth(3)).toHaveText(`${(detected / 100).toFixed(5)} (${detected} of 100)`);
      await expect(page.locator('#cs-strip .big-strip-list')).toHaveAttribute('data-marked', d.corrupted.join(' '));
    }
    // Changing the parameters retires the measured points.
    await page.locator('#cs-d').fill('6');
    await expect(page.locator('#cs-out .evidence-retired')).toContainText('retired');
  });

  test('two bad blocks that cancel (review S1): weights ν and p − ν on two altered blocks verify, every check green; the random-weight control is rejected', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /A cheating server/);
    await page.locator('#cs-cancel-run').click();
    const out = page.locator('#cs-cancel-out');
    await expect(out.locator('.verdict[data-verdict="accepted-hits-cancelled"]')).toBeVisible({ timeout: 30_000 });
    await expect(out.locator('.verdict')).toContainText('ACCEPTED — AND BOTH CHALLENGED BAD BLOCKS ARE ALTERED');
    const keys = await out.locator('#cs-cancel-checks [data-check]').evaluateAll((n) => n.map((e) => `${(e as HTMLElement).dataset.check}:${(e as HTMLElement).dataset.ok}`));
    expect(keys).toEqual(['challenge:true', 'parse:true', 'equation:true']);
    type Ex = { challenge: Wire; response: { mu: string; sigma: string }; accepted: boolean };
    type Data = Ex & { n: number; altered: number[]; alpha: string; prfKey: string; control: Ex };
    const d = await raw<Data>(page, 'cs-cancel-raw');
    expect(d.n).toBe(100);
    const [a, b] = d.altered;
    const nu = (q: Wire, i: number): bigint => H(q.find((x) => x.i === i)!.nu);
    // Both altered blocks are challenged, and their weights sum to 0 mod p.
    expect(mod(nu(d.challenge, a) + nu(d.challenge, b))).toBe(0n);
    expect(mod(nu(d.control.challenge, a) + nu(d.control.challenge, b))).not.toBe(0n);
    // Re-derive both exchanges from the test file: blocks a and b held as m + 1, original tags kept.
    const blocks = Array.from({ length: 100 }, (_, i) => testBlock(i));
    const tags = blocks.map((m, i) => mod(H(d.alpha) * m + f(d.prfKey, i)));
    const held = blocks.map((m, i) => (i === a || i === b ? mod(m + 1n) : m));
    expect(d.response).toEqual(respond(d.challenge, held, tags));
    expect(d.control.response).toEqual(respond(d.control.challenge, held, tags));
    expect(verifies(d.challenge, d.response, d.alpha, d.prfKey)).toBe(true);
    expect(verifies(d.control.challenge, d.control.response, d.alpha, d.prfKey)).toBe(false);
    expect([d.accepted, d.control.accepted]).toEqual([true, false]);
    await expect(out.locator('[data-field="control"]')).toHaveAttribute('data-accepted', 'false');
    // The three statements are on the page, apart.
    const st = page.locator('#cs-statements');
    await expect(st).toContainText('The challenge names at least one bad block');
    await expect(st).toContainText('minus at most P(two or more hits)/(p − 1)');
    await expect(st).toContainText('these runs use the lab’s test blocks and attempt no extraction');
  });

  test('the negative claim: one dropped block in 1,000 passes a ten-block audit with every check green, and the limitation is on screen', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /A cheating server/);
    const out = page.locator('#cs-fixture-out');
    // 1. Reached: a ten-block audit misses the one dropped block 99 times in 100; try up to six audits.
    for (let attempt = 0; attempt < 6; attempt++) {
      await page.locator('#cs-fixture-run').click();
      await expect(out.locator('.verdict')).toHaveCount(1, { timeout: 30_000 });
      if ((await out.locator('.verdict').getAttribute('data-verdict')) === 'passed-block-missing') break;
    }
    await expect(out.locator('.verdict[data-verdict="passed-block-missing"]')).toBeVisible();
    await expect(out.locator('.verdict')).toContainText('AUDIT PASSED — AND A BLOCK IS MISSING');
    // 2. Every check the verifier made is enforced and green.
    const keys = await out.locator('#cs-fixture-checks [data-check]').evaluateAll((n) => n.map((e) => `${(e as HTMLElement).dataset.check}:${(e as HTMLElement).dataset.ok}`));
    expect(keys).toEqual(['challenge:true', 'parse:true', 'equation:true']);
    await expect(out.locator('#cs-fixture-checks [data-enforced="false"]')).toHaveCount(0);
    // …and the block really is missing, and the accepted answer really verifies, re-derived here.
    type Data = { n: number; dropped: number; alpha: string; prfKey: string; blockDropped: string; challenge: Wire; response: { mu: string; sigma: string }; accepted: boolean };
    const d = await raw<Data>(page, 'cs-fixture-raw');
    expect(d.n).toBe(1000);
    expect(H(d.blockDropped)).toBe(testBlock(d.dropped));
    expect(d.challenge).toHaveLength(10);
    expect(d.challenge.map((x) => x.i)).not.toContain(d.dropped);
    const blocks = Array.from({ length: 1000 }, (_, i) => (i === d.dropped ? null : testBlock(i)));
    const tags = blocks.map((m, i) => (m === null ? null : mod(H(d.alpha) * m + f(d.prfKey, i))));
    expect(d.response).toEqual(respond(d.challenge, blocks, tags));
    expect(verifies(d.challenge, d.response, d.alpha, d.prfKey)).toBe(true);
    await expect(out.locator('.big-strip-list')).toHaveAttribute('data-marked', String(d.dropped));
    // 3. The limitation is stated, visibly, in this state.
    const claim = out.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('Passing this audit means the challenged blocks were available now.');
    await expect(claim).toContainText('a server that drops a small fraction passes most audits');
  });

  test('why not just hash: the reply sizes follow c × (15 + 32) and 32 bytes of payload, the JSON and challenge sizes are counted by hand, and the per-block MACs re-verify with node:crypto', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Why not just hash/);
    await page.locator('#hs-run').click();
    await expect(page.locator('#hs-out .verdict[data-verdict="both-passed"]')).toBeVisible({ timeout: 30_000 });
    type Data = { n: number; macKey: string; rows: { c: number; macBytes: number; swBytes: number; macJson: number; swJson: number; upMac: number; upSw: number; upMacJson: number; upSwJson: number; macOk: boolean; swOk: boolean; challenge: number[] }[]; sample: { c: number; returned: { i: number; block: string; mac: string }[] } };
    const d = await raw<Data>(page, 'hs-raw');
    expect(d.rows.map((r) => r.c)).toEqual([1, 10, 100, 300]);
    for (const r of d.rows) {
      expect(r.macBytes).toBe(r.c * (15 + 32));
      expect(r.swBytes).toBe(32);
      expect(new Set(r.challenge).size).toBe(r.c);
      await expect(page.locator(`#hs-table tr[data-c="${r.c}"] [data-field="mac-bytes"]`)).toHaveText(`${r.macBytes.toLocaleString('en-US')} bytes`);
      // Review S2, counted by hand from the JSON shapes: {"mu":"<32>","sigma":"<32>"} is 7 + 32 + 11 + 32 + 2 = 84;
      // a challenge item {"i":<i>,"nu":"<32>"} is 46 + digits(i); a MAC item {"i":<i>,"block":"<30>","mac":"<64>"}
      // is 120 + digits(i); a list adds c − 1 commas and two brackets. Binary payload: 4-byte index, 16-byte weight.
      const digits = r.challenge.reduce((a, i) => a + String(i).length, 0);
      const list = r.c - 1 + 2;
      expect([r.swJson, r.macJson, r.upMac, r.upSw, r.upMacJson, r.upSwJson]).toEqual([84, 120 * r.c + digits + list, 4 * r.c, 20 * r.c, digits + list, 46 * r.c + digits + list]);
      const row = page.locator(`#hs-table tr[data-c="${r.c}"]`);
      await expect(row.locator('[data-field="sw-json"]')).toHaveText('84 bytes as JSON, as sent here');
      await expect(row.locator('[data-field="mac-json"]')).toHaveText(`${r.macJson.toLocaleString('en-US')} bytes as JSON`);
      const up = page.locator(`#hs-upload tr[data-c="${r.c}"]`);
      await expect(up.locator('[data-field="up-sw"]')).toHaveText(`${(20 * r.c).toLocaleString('en-US')} bytes`);
      await expect(up.locator('[data-field="up-mac"]')).toHaveText(`${(4 * r.c).toLocaleString('en-US')} bytes`);
      await expect(up.locator('[data-field="up-sw-json"]')).toHaveText(`${r.upSwJson.toLocaleString('en-US')} as JSON, as sent here`);
    }
    await expect(page.locator('#hs-table [data-field="download-bytes"]')).toContainText('15,000 bytes');
    expect(d.sample.returned).toHaveLength(10);
    for (const { i, block, mac } of d.sample.returned) {
      expect(H(block)).toBe(testBlock(i));
      const msg = Buffer.concat([Buffer.from([i >>> 24, (i >>> 16) & 255, (i >>> 8) & 255, i & 255]), Buffer.from(block, 'hex')]);
      expect(createHmac('sha256', Buffer.from(d.macKey, 'hex')).update(msg).digest('hex')).toBe(mac);
    }
  });

  test('reconstruction: half the blocks rebuild the file byte for byte; one more lost and it fails; an altered block is discarded as an erasure', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Reconstruction/);
    await expect(page.locator('#rb-blk-0')).toBeVisible();
    type Data = { k: number; n: number; fileBytes: number; alpha: string; prfKey: string; blocks: string[]; tags: string[]; lost: number[]; altered: number | null; used: number[]; rebuilt: string | null };
    await page.locator('#rb-fixture').click();
    await page.locator('#rb-run').click();
    await expect(page.locator('#rb-out .verdict[data-verdict="rebuilt"]')).toBeVisible();
    const d = await raw<Data>(page, 'rb-raw');
    expect(d.lost).toEqual(Array.from({ length: d.k }, (_, j) => 2 * j));
    // Interpolate independently through the survivors and read the file off the data positions.
    const kept = Array.from({ length: d.n }, (_, i) => i).filter((i) => !d.lost.includes(i));
    expect(d.used).toEqual(kept.slice(0, d.k));
    const a = coefficients(kept.slice(0, d.k).map((i) => BigInt(i + 1)), kept.slice(0, d.k).map((i) => H(d.blocks[i])));
    const data = Array.from({ length: d.k }, (_, j) => evalAt(a, BigInt(j + 1)));
    const bytes = Buffer.concat(data.map((x) => Buffer.from(x.toString(16).padStart(30, '0'), 'hex'))).subarray(0, d.fileBytes);
    expect(d.rebuilt).toBe(bytes.toString('hex'));
    await expect(page.locator('#rb-compare [data-field="rebuilt"]')).toHaveText(bytes.toString('utf8'));
    await expect(page.locator('#rb-compare [data-field="original"]')).toHaveText(bytes.toString('utf8'));
    // Retirement on a change; then one block more is too few.
    await page.locator('#rb-more').click();
    await expect(page.locator('#rb-out .evidence-retired')).toContainText('retired');
    await page.locator('#rb-run').click();
    await expect(page.locator('#rb-out .verdict[data-verdict="too-few"]')).toContainText(`only ${d.k - 1} trustworthy blocks survive and ${d.k} are needed`);
    // Back to half lost, and block 1 altered: its tag fails, it is discarded, and k − 1 remain.
    await page.locator('#rb-fixture').click();
    await page.locator('#rb-alter').selectOption('1');
    await page.locator('#rb-run').click();
    await expect(page.locator('#rb-out .verdict[data-verdict="too-few"]')).toBeVisible();
    await expect(page.locator('#rb-strip [data-block="1"]')).toHaveAttribute('data-state', 'discarded');
    expect(mod(H(d.alpha) * mod(H(d.blocks[1]) + 1n) + f(d.prfKey, 1))).not.toBe(H(d.tags[1]));
  });

  test('what is not covered: the extraction threshold ω recomputed for n = 1,000 and ρ = 1/2', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /What is not covered/);
    for (const l of [10, 80, 300]) {
      const v = l * Math.log10(500 / (1000 - l + 1));
      await expect(page.locator(`#lm-omega tr[data-l="${l}"] [data-field="sampling"]`)).toHaveText(`10^${v.toFixed(1)}`);
    }
    await expect(page.locator('#lm-nongoals li')).toHaveCount(5);
    // Review S3: the field size is not a security level; the file-tag simplification and what it changes.
    await expect(page.locator('#lm-field')).toContainText('It is not a security level for the construction.');
    await expect(page.locator('#lm-filetag')).toContainText('t = n ‖ Enc(k ‖ α) ‖ MAC(n ‖ Enc(k ‖ α))');
    await expect(page.locator('#lm-filetag')).toContainText('it does not make the audit equation any different');
    await expect(page.locator('#panel-limits')).toContainText('not built here');
  });
});
