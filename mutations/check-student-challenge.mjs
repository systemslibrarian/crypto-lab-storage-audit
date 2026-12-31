/**
 * Student Challenge: every mutation below breaks the CHALLENGER or the
 * CHECKER (never the display), and each must be caught by a named owning
 * assertion in an executed test. Syntax, import and unrelated runtime failures
 * do not count. Adapted from crypto-lab-nonce-collision's runner of the same
 * name; the restored source must pass the same tests it passed before.
 *
 * Writes test-results/student-challenge-mutations.json as evidence.
 */
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'storage-audit-challenge-mutations-'));
const CHALLENGE = "src/challenge/agg-game.ts";
const TESTS = ["src/challenge/agg-game.test.ts", "src/challenge/fixtures.test.ts"];
const digest = (text) => createHash('sha256').update(text).digest('hex');
// The game ships in the lazily loaded Challenge chunk, so the production build is
// fingerprinted over every script asset, not the index entry alone.
const productionBundle = () => {
  const files = readdirSync(join(temporary, 'dist/assets')).filter((name) => name.endsWith('.js')).sort();
  if (!files.some((name) => /^student-challenge-[^.]+\.js$/.test(name))) throw new Error(`Expected a student-challenge-<hash>.js chunk, found ${files.join(', ') || 'none'}.`);
  const h = createHash('sha256');
  for (const file of files) h.update(file).update(readFileSync(join(temporary, 'dist/assets', file)));
  return { file: files.join(' '), sha256: h.digest('hex') };
};
const originals = Object.fromEntries([CHALLENGE].map((file) => [file, readFileSync(join(root, file), 'utf8')]));
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages['node_modules/crypto-lab-hidden-bit'];

/** Each mutation names the test title that must fail with an assertion. */
const owners = {
  "inverted scorer": "the worked program wins exactly as predicted: single-mask 1, double-mask 0, two-rounds 1, fixed-cohort 0",
  "a second round always allowed": "fails closed: a bad drop list, too many rounds, a changed cohort, an answer first, a malformed answer, sticky failure",
  "self mask switched off": "the worked program wins exactly as predicted: single-mask 1, double-mask 0, two-rounds 1, fixed-cohort 0",
  "cohort never fixed": "fails closed: a bad drop list, too many rounds, a changed cohort, an answer first, a malformed answer, sticky failure",
  "late messages withheld": "the view: every masked input, rebuilt masks only for claimed dropouts and self masks only for the rest, and the true sum",
  "self masks shown for claimed dropouts": "the view: every masked input, rebuilt masks only for claimed dropouts and self masks only for the rest, and the true sum",
  "too many dropouts accepted": "fails closed: a bad drop list, too many rounds, a changed cohort, an answer first, a malformed answer, sticky failure",
  "duplicate dropouts accepted": "fails closed: a bad drop list, too many rounds, a changed cohort, an answer first, a malformed answer, sticky failure",
  "forgotten sticky failure": "fails closed: a bad drop list, too many rounds, a changed cohort, an answer first, a malformed answer, sticky failure",
  "any answer accepted": "fails closed: a bad drop list, too many rounds, a changed cohort, an answer first, a malformed answer, sticky failure",
  "answer before a round accepted": "fails closed: a bad drop list, too many rounds, a changed cohort, an answer first, a malformed answer, sticky failure",
  "secrets not from crypto randomness": "draws exactly 16 random bytes per game, two per user, and refuses a bad random source",
};

/** [name, [[file, before, after], ...]] — each anchor must occur exactly once. */
const mutations = [
  ["inverted scorer", [[CHALLENGE, "const won = a.x0 === inputs[0];", "const won = a.x0 !== inputs[0];"]]],
  ["a second round always allowed", [[CHALLENGE, "if (claims.length >= ex.rounds) throw new RangeError(ROUNDS_MESSAGE);", "if (claims.length >= ex.rounds + 1) throw new RangeError(ROUNDS_MESSAGE);"]]],
  ["self mask switched off", [[CHALLENGE, "const view = await playRound(inputs, ex.selfMask, dropped);", "const view = await playRound(inputs, ex.selfMask && ex.rounds > 1, dropped);"]]],
  ["cohort never fixed", [[CHALLENGE, "if (ex.fixedCohort && claims.length > 0 && claims[0].join() !== dropped.join())", "if (ex.fixedCohort && claims.length > 9 && claims[0].join() !== dropped.join())"]]],
  ["late messages withheld", [[CHALLENGE, "    masked[String(u)] = y[0];\n", "    if (!dropped.includes(u)) masked[String(u)] = y[0];\n"]]],
  ["self masks shown for claimed dropouts", [[CHALLENGE, "  for (const [u, seed] of agg.selfSeeds) selfMasks[String(u)] = prg(seed, 1)[0];", "  for (const [u, seed] of agg.selfSeeds) selfMasks[String(u)] = prg(seed, 1)[0];\n  for (const u of dropped) if (selfMask) selfMasks[String(u)] = 0;"]]],
  ["too many dropouts accepted", [[CHALLENGE, "Array.isArray(v) && v.length <= MAX_DROPPED &&", "Array.isArray(v) && v.length <= MAX_DROPPED + 1 &&"]]],
  ["duplicate dropouts accepted", [[CHALLENGE, " && new Set(v).size === v.length;", " && new Set(v).size > 0 || (Array.isArray(v) && v.length === 0);"]]],
  ["forgotten sticky failure", [[CHALLENGE, "    if (failure) throw failure;\n    if (closed)", "    if (closed)"]]],
  ["any answer accepted", [[CHALLENGE, "if (!(typeof x0 === 'number' && Number.isInteger(x0) && x0 >= 0 && x0 < R)) return fail(new TypeError(RETURN_MESSAGE));", "if (!(typeof x0 === 'number')) return fail(new TypeError(RETURN_MESSAGE));"]]],
  ["answer before a round accepted", [[CHALLENGE, "if (claims.length === 0) return fail(new Error(FIRST_MESSAGE));", "if (claims.length < 0) return fail(new Error(FIRST_MESSAGE));"]]],
  ["secrets not from crypto randomness", [[CHALLENGE, "const bytes = platform.randomBytes(GAME_BYTES);", "const bytes = platform.randomBytes(GAME_BYTES + 1).slice(0, GAME_BYTES);"]]],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  baselineBundle: null,
  validationCommand: 'npm run build',
  sources: Object.fromEntries(Object.entries(originals).map(([file, text]) => [file, digest(text)])),
  testsSha256: Object.fromEntries(TESTS.map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  mutations: [],
  restoredPassed: 0,
  restoredBundle: null,
  restored: false,
  allKilled: false,
};

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], { cwd: temporary, encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...TESTS, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'], {
    cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  let report;
  try { report = JSON.parse(readFileSync(reportPath, 'utf8')); }
  catch { throw new Error(`Vitest did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`); }
  const failedAssertions = report.testResults.flatMap((file) => file.assertionResults
    .filter((test) => test.status === 'failed')
    .map((test) => ({ name: test.fullName, messages: test.failureMessages })));
  return { code: result.status, report, failedAssertions };
}

const restoreAll = () => { for (const [file, text] of Object.entries(originals)) writeFileSync(join(temporary, file), text); };
const SKIP = new Set(['node_modules', '.git', 'dist', 'test-results', 'playwright-report']);

try {
  cpSync(root, temporary, { recursive: true, filter: (src) => !SKIP.has(src.slice(root.length + 1).split(/[\\/]/)[0]) });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  evidence.baselineBundle = productionBundle();
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass before checking mutations.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, edits] of mutations) {
    restoreAll();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    requireBuild(`Mutation ${name}`);
    const mutatedBundle = productionBundle();
    if (mutatedBundle.sha256 === evidence.baselineBundle.sha256) throw new Error(`SURVIVED BUILD HASH: ${name}`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find((test) => test.name.endsWith(owners[name]));
    if (!owner || !owner.messages.some((message) => /AssertionError|promise resolved .*instead of rejecting|expected .* to (throw|be|equal)/s.test(message))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion (${owners[name]}); failures were: ${result.failedAssertions.map((t) => t.name).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      owner: owner.name,
      failureMessages: owner.messages.map((m) => m.slice(0, 600)),
      otherFailures: result.failedAssertions.filter((t) => t !== owner).map((t) => t.name),
      typecheckPassed: true,
      buildPassed: true,
      productionBundle: mutatedBundle,
      productionBundleChanged: true,
      mutatedSha256: Object.fromEntries(edits.map(([file]) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.log(`KILLED: ${name} (${owner.name}).`);
  }
  restoreAll();
  requireBuild('Restoration');
  evidence.restoredBundle = productionBundle();
  const restored = runTests();
  evidence.restoredPassed = restored.report.numPassedTests;
  evidence.restored = restored.code === 0 && evidence.restoredPassed === evidence.baselinePassed
    && evidence.restoredBundle.sha256 === evidence.baselineBundle.sha256
    && Object.entries(originals).every(([file, text]) => digest(readFileSync(join(temporary, file), 'utf8')) === digest(text)
      && digest(readFileSync(join(root, file), 'utf8')) === digest(text));
  if (!evidence.restored) throw new Error('The restored tests or original source integrity check failed.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} challenger and checker mutations were detected by executed tests; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  const serializedEvidence = JSON.stringify(evidence, null, 2) + '\n';
  mkdirSync(join(root, 'test-results'), { recursive: true });
  mkdirSync(join(root, 'docs/evidence'), { recursive: true });
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), serializedEvidence);
  writeFileSync(join(root, 'docs/evidence/student-challenge-mutations.json'), serializedEvidence);
  rmSync(temporary, { recursive: true, force: true });
}
