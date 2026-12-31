/**
 * The storage server (invariant 2: this module never sees α or the PRF key).
 *
 * It is built from a StoredFile — coded blocks and tags, nothing else — and
 * answers a wire challenge with μ = Σ ν_i·m_i and σ = Σ ν_i·σ_i (mod p).
 *
 * Behaviours:
 *   honest     keeps everything;
 *   drop       has silently lost some blocks AND their tags; when one is
 *              challenged it answers anyway, using 0 for what it lost;
 *   alter      has changed some blocks (each + 1) but kept the original tags;
 *   malformed  answers with μ = p, which is not an element of Z_p.
 */
import { add, hex32, mod, mul, parseElement, P } from '../por/field';
import type { StoredFile } from '../por/tag';

export type Behaviour =
  | { readonly kind: 'honest' }
  | { readonly kind: 'drop'; readonly blocks: ReadonlySet<number> }
  | { readonly kind: 'alter'; readonly blocks: ReadonlySet<number> }
  | { readonly kind: 'malformed' };

export const BAD_QUERY = 'The server refuses a challenge that is not a list of {i, nu} with i in range and nu in Z_p.';

export interface ServerResponse { readonly mu: string; readonly sigma: string }

export class StorageServer {
  private readonly blocks: (bigint | null)[];
  private readonly tags: (bigint | null)[];

  constructor(file: StoredFile, readonly behaviour: Behaviour = { kind: 'honest' }) {
    // Copy only what a server is given. A StoredFile has no keys; this copy cannot acquire any.
    this.blocks = file.blocks.map((m, i) => (behaviour.kind === 'drop' && behaviour.blocks.has(i) ? null : behaviour.kind === 'alter' && behaviour.blocks.has(i) ? mod(m + 1n) : m));
    this.tags = file.tags.map((s, i) => (behaviour.kind === 'drop' && behaviour.blocks.has(i) ? null : s));
  }

  get n(): number {
    return this.blocks.length;
  }

  /** Which blocks this server still holds unchanged (for the page's block strip). */
  status(i: number): 'kept' | 'dropped' | 'altered' {
    if (this.behaviour.kind === 'drop' && this.behaviour.blocks.has(i)) return 'dropped';
    if (this.behaviour.kind === 'alter' && this.behaviour.blocks.has(i)) return 'altered';
    return 'kept';
  }

  /** What the server returns for one block when asked to send it whole. */
  block(i: number): { m: bigint; sigma: bigint } | null {
    const m = this.blocks[i];
    const sigma = this.tags[i];
    return m === null || m === undefined || sigma === null || sigma === undefined ? null : { m, sigma };
  }

  respond(challenge: unknown): ServerResponse {
    if (!Array.isArray(challenge)) throw new TypeError(BAD_QUERY);
    let mu = 0n;
    let sigma = 0n;
    for (const item of challenge) {
      const i = (item as { i?: unknown })?.i;
      const nu = parseElement((item as { nu?: unknown })?.nu);
      if (typeof i !== 'number' || !Number.isInteger(i) || i < 0 || i >= this.n || nu === null) throw new TypeError(BAD_QUERY);
      mu = add(mu, mul(nu, this.blocks[i] ?? 0n));
      sigma = add(sigma, mul(nu, this.tags[i] ?? 0n));
    }
    if (this.behaviour.kind === 'malformed') return { mu: hex32(P), sigma: hex32(sigma) };
    return { mu: hex32(mu), sigma: hex32(sigma) };
  }
}
