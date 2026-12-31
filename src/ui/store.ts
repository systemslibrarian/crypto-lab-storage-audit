/**
 * The file the client is working with, shared by exhibits 02, 03 and 06.
 * Exhibit 02 replaces it; the others read whichever file is current when they run.
 */
import { encodeFile, type Encoded } from '../por/tag';

export const DEFAULT_TEXT = 'Meet at the north reading room at noon. Bring the ledger and the spare key.';
export const MAX_BYTES = 180;

let current: Promise<{ text: string; enc: Encoded }> | null = null;
const listeners = new Set<() => void>();

export function setFile(text: string): Promise<{ text: string; enc: Encoded }> {
  current = encodeFile(new TextEncoder().encode(text)).then((enc) => ({ text, enc }));
  void current.then(() => listeners.forEach((f) => f()));
  return current;
}

export function currentFile(): Promise<{ text: string; enc: Encoded }> {
  return current ?? setFile(DEFAULT_TEXT);
}

/** Called after exhibit 02 encodes a new file. */
export function onFileChange(f: () => void): void {
  listeners.add(f);
}
