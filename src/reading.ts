import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const JK = '10.1145/1315245.1315317';
const PDP = '10.1145/1315245.1315318';
const SW = '10.1007/s00145-012-9129-2';
const RDC = '10.1145/1952982.1952994';
const BJO = '10.1145/1655008.1655015';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [JK]: 'Juels and Kaliski (ACM CCS 2007)',
  [PDP]: 'Ateniese et al. (ACM CCS 2007)',
  [SW]: 'Shacham and Waters (J. Cryptology 2013)',
  [RDC]: 'Ateniese et al. (ACM TISSEC 2011)',
  [BJO]: 'Bowers, Juels and Oprea (ACM CCSW 2009)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-problem': [
    { paper: JK, why: 'Defines a proof of retrievability: a concise proof from an archive that the user can retrieve the whole file, with communication and the user’s storage essentially independent of the file’s length.' },
    { paper: PDP, why: 'Provable data possession: the client checks that an untrusted server still has its data without retrieving it, by sampling random blocks instead of reading them all.' },
  ],
  'panel-encode': [
    { paper: SW, why: 'Section 3.2, the private-verification scheme: erasure-code the file, split it into blocks in Z_p, choose a fresh PRF key and α for the file, and tag each block as f_k(i) + α·m_i. This lab uses one sector per block.' },
    { paper: RDC, why: 'Reed–Solomon codes are maximum distance separable: an (n, k) code recovers from up to n − k erasures. Encoding the file before spot checking is what makes small, undetected losses harmless.' },
  ],
  'panel-audit': [
    { paper: SW, why: 'The challenge is a set of index–weight pairs, the response is one μ and one σ, and the verifier checks σ = α·μ + Σ ν_i·f_k(i). A response that does not parse as elements of Z_p is rejected.' },
  ],
  'panel-cheat': [
    { paper: PDP, why: 'Section 5.1: the probability of catching a server that deleted t of n blocks when c are challenged, its exact product form and its two bounds, and the observation that a fixed c catches a fixed fraction whatever the file’s size.' },
    { paper: BJO, why: 'Spot checking only catches a large corruption rate reliably; an outer error-correcting code is what protects the file against a small one.' },
  ],
  'panel-hash': [
    { paper: SW, why: 'Homomorphic authenticators aggregate into one value, which is why the private scheme has the shortest response of any proof of retrievability with private verification.' },
    { paper: JK, why: 'Sentinels — hidden check blocks the verifier asks for — support only as many challenges as were embedded: the cost a scheme pays for not tagging every block.' },
  ],
  'panel-rebuild': [
    { paper: RDC, why: 'Robust auditing combines spot checking with erasure coding; corrupted blocks are detected and treated as erasures, and the code rebuilds the file from the rest.' },
    { paper: BJO, why: 'Block authenticators turn an erasure code into an error-correcting code: a block whose tag fails is thrown away as an erasure, not trusted.' },
    { paper: SW, why: 'The extractor rebuilds a ρ fraction of the coded blocks from a server that answers enough challenges, and the rate-ρ erasure code rebuilds the file from them.' },
  ],
  'panel-limits': [
    { paper: SW, why: 'Section 3.3 builds the publicly verifiable scheme from BLS signatures with a pairing; Theorem 4.3 states when extraction succeeds, in terms of the fraction of challenges a server answers correctly.' },
  ],
  challenge: [
    { paper: SW, why: 'The scheme the game attacks: a fresh PRF key and α for each file and fresh random challenges. Each exercise but the last breaks one of those rules.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-problem': 'The problem',
  'panel-encode': 'Encode and tag',
  'panel-audit': 'An honest audit',
  'panel-cheat': 'A cheating server',
  'panel-hash': 'Why not just hash?',
  'panel-rebuild': 'Reconstruction',
  'panel-limits': 'What is not covered',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
