/*
 * Monoalphabetic substitution / cryptogram auto-solver — recover the plaintext
 * (and the substitution alphabet) from a simple-substitution cipher with NO key
 * known. The 26! ≈ 4×10²⁶ possible keys rule out brute force, so this searches
 * for the key whose decryption reads most like English:
 *
 *   Fitness. Every candidate key decrypts the ciphertext; the decryption is
 *   scored by its trigram fitness — the summed log-probability of its letter
 *   triples against real English (`trigrams.ts`, generated from this site's own
 *   ~1.14M-letter corpus). Correct English is dense in common triples (THE, AND,
 *   ING); any wrong mapping injects rare ones (-QZ, JX-) and scores strictly
 *   lower, so higher fitness means a more English-like — and more correct —
 *   decryption. Trigram (not single-letter) fitness is essential: a near-miss
 *   can match letter frequencies yet cannot fake a whole sheet of real triples.
 *
 *   Search. Fitness is maximised by simulated annealing — the textbook attack on
 *   the substitution cipher. Starting from a frequency-matched key (most common
 *   cipher letter → E, next → T, …), it repeatedly swaps two letters' plaintext
 *   targets, always accepting an improvement and sometimes accepting a setback
 *   (with probability e^{Δ/T}) so it can climb out of the local optima that trap
 *   a plain greedy hill-climb. The temperature T cools from high to zero; a final
 *   greedy pass locks in the nearest optimum. Several annealing runs from
 *   different starts, plus the greedy frequency seed, are raced and the
 *   highest-scoring decryption wins.
 *
 * Determinism: the only randomness is the annealing, driven by a *seeded* PRNG
 * (mulberry32) — never Math.random — so the same ciphertext always yields the
 * same solution (reproducible, shareable, testable).
 */
import { TRIGRAM_LOG } from "./trigrams.js";

const A = 65; // 'A'
const LOWER_A = 97; // 'a'

/**
 * Substitution ciphers need a fair amount of text for the statistics to lock on;
 * below this many letters the result grows unreliable (still attempted — the UI
 * just warns). Realistic cryptograms of ~150+ letters solve at ≥95%.
 */
export const MIN_LETTERS = 20;

/** Default number of annealing runs raced against the greedy frequency seed. */
export const DEFAULT_RUNS = 5;

/**
 * Hard cap on annealing runs — bounds the engine API against a caller passing a
 * huge (or non-finite) `runs`, which would otherwise make the solve loop run for
 * an unbounded time. The UI never sets `runs`, but the exported function is part
 * of the public engine surface, so it must be self-limiting.
 */
const MAX_RUNS = 50;

/**
 * Cap on how many letters feed the scorer — a DoS guard so a megabyte of pasted
 * text can't make each of the half-million-plus swap evaluations O(huge). A few
 * hundred letters already determine the key; 1500 is comfortable headroom and
 * bounds a solve to ~1.3s regardless of input size.
 */
const MAX_SCORE_LEN = 1500;

/** English letters by descending frequency — the target of the frequency seed. */
const ENGLISH_FREQ_ORDER = "ETAOINSHRDLCUMWFGYPBVKJXQZ";
const IDENTITY_KEY = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

// Annealing schedule (tuned for trigram fitness on this corpus): temperature
// falls linearly from T_START to 0 over TEMP_STEPS plateaus of INNER swaps each.
const T_START = 20;
const TEMP_STEPS = 100;
const INNER = 1000;

export interface SubstitutionSolution {
  /** Decoded text, with original case and every non-letter preserved. */
  plaintext: string;
  /**
   * Recovered substitution alphabet as a 26-char A–Z string: `key[c]` is the
   * plaintext letter that cipher letter `c` (0 = A … 25 = Z) decodes to.
   */
  key: string;
  /** Trigram fitness (summed log-probability) of the recovered plaintext. */
  score: number;
  /** Count of A–Z letters in the input (case-insensitive). */
  letters: number;
  /** Annealing runs performed (excludes the greedy frequency seed). */
  runs: number;
}

export interface SolveOptions {
  /** Annealing runs; more = more robust on short/hard texts (default 5). */
  runs?: number;
  /** PRNG seed for the annealing (fixed default → deterministic output). */
  seed?: number;
}

/** A–Z letters of `text` as 0–25 values (case-folded); every other char dropped. */
function lettersOf(text: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= A && c <= A + 25) out.push(c - A);
    else if (c >= LOWER_A && c <= LOWER_A + 25) out.push(c - LOWER_A);
  }
  return out;
}

/** Per-letter A–Z counts (index 0 = A … 25 = Z), case-insensitive. */
export function letterCounts(text: string): number[] {
  const counts = new Array(26).fill(0);
  for (const v of lettersOf(text)) counts[v]++;
  return counts;
}

/**
 * Trigram fitness of arbitrary text: the summed log-probability of every
 * consecutive letter-triple in its case-folded A–Z stream. Non-letters are
 * removed (triples bridge across them) so scoring matches how `trigrams.ts` was
 * counted. Higher = more English-like. Texts under 3 letters score 0.
 */
export function scoreText(text: string): number {
  const stream = lettersOf(text);
  const n = stream.length;
  if (n < 3) return 0;
  let s = 0;
  let a = stream[0];
  let b = stream[1];
  for (let i = 2; i < n; i++) {
    const c = stream[i];
    s += TRIGRAM_LOG[(a * 26 + b) * 26 + c];
    a = b;
    b = c;
  }
  return s;
}

/**
 * Decode `text` with a 26-letter substitution key (`key[cipherIndex]` = plaintext
 * letter). Case is preserved; non-letters pass through unchanged. An invalid key
 * (not 26 A–Z letters) returns the text unchanged rather than throwing.
 */
export function decodeWithKey(text: string, key: string): string {
  if (!/^[A-Z]{26}$/.test(key)) return text;
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= A && c <= A + 25) out += key[c - A];
    else if (c >= LOWER_A && c <= LOWER_A + 25) out += key[c - LOWER_A].toLowerCase();
    else out += text[i];
  }
  return out;
}

/** Small fast seeded PRNG (mulberry32) — deterministic, no Math.random. */
function mulberry32(seed: number): () => number {
  let s = seed >>> 0;
  return function () {
    s = (s + 0x6d2b79f5) | 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Frequency-seed key as a plain-index array: keyArr[cipherIndex] = plainIndex. */
function frequencySeedKey(counts: number[]): number[] {
  // Cipher letters, most frequent first (stable by letter on ties).
  const order = Array.from({ length: 26 }, (_, i) => i).sort((x, y) => counts[y] - counts[x] || x - y);
  const key = new Array(26).fill(0);
  for (let rank = 0; rank < 26; rank++) {
    key[order[rank]] = ENGLISH_FREQ_ORDER.charCodeAt(rank) - A;
  }
  return key;
}

/** In-place Fisher–Yates shuffle using the seeded PRNG. */
function shuffle(arr: number[], rng: () => number): void {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
}

/** Trigram fitness of the decryption of `cipher` under `key` (the hot scorer). */
function scoreKey(cipher: Int8Array, key: number[]): number {
  const n = cipher.length;
  if (n < 3) return 0;
  let s = 0;
  let a = key[cipher[0]];
  let b = key[cipher[1]];
  for (let i = 2; i < n; i++) {
    const c = key[cipher[i]];
    s += TRIGRAM_LOG[(a * 26 + b) * 26 + c];
    a = b;
    b = c;
  }
  return s;
}

/**
 * Greedy polish: from `key`, try every pair-swap, commit any that improves
 * fitness, loop until a whole pass makes no gain. Mutates `key`; returns its
 * final score. Locks an annealed key onto its nearest local optimum.
 */
function climb(cipher: Int8Array, key: number[]): number {
  let best = scoreKey(cipher, key);
  let improved = true;
  while (improved) {
    improved = false;
    for (let i = 0; i < 25; i++) {
      for (let j = i + 1; j < 26; j++) {
        const tmp = key[i];
        key[i] = key[j];
        key[j] = tmp;
        const score = scoreKey(cipher, key);
        if (score > best) {
          best = score;
          improved = true;
        } else {
          key[j] = key[i];
          key[i] = tmp;
        }
      }
    }
  }
  return best;
}

/**
 * One simulated-annealing run from `start`. Temperature falls linearly from
 * T_START to 0; at each level INNER random swaps are proposed and accepted by the
 * Metropolis rule. Returns the best-scoring key seen anywhere along the walk.
 */
function anneal(cipher: Int8Array, start: number[], rng: () => number): number[] {
  const key = start.slice();
  let curr = scoreKey(cipher, key);
  let best = key.slice();
  let bestScore = curr;
  for (let level = 0; level < TEMP_STEPS; level++) {
    // Cool linearly from T_START (level 0) to exactly 0 on the final plateau, so
    // the last level is pure greedy and the T~0 guard below is genuinely exercised.
    const T = T_START * (1 - level / (TEMP_STEPS - 1));
    for (let it = 0; it < INNER; it++) {
      let i = Math.floor(rng() * 26);
      let j = Math.floor(rng() * 26);
      if (i === j) j = (j + 1) % 26;
      const tmp = key[i];
      key[i] = key[j];
      key[j] = tmp;
      const cand = scoreKey(cipher, key);
      const d = cand - curr;
      if (d >= 0 || (T > 1e-9 && rng() < Math.exp(d / T))) {
        curr = cand;
        if (cand > bestScore) {
          bestScore = cand;
          best = key.slice();
        }
      } else {
        key[j] = key[i];
        key[i] = tmp;
      }
    }
  }
  return best;
}

/** A–Z string for a plain-index key array. */
function keyToString(key: number[]): string {
  let s = "";
  for (let i = 0; i < 26; i++) s += String.fromCharCode(key[i] + A);
  return s;
}

/**
 * Solve a monoalphabetic substitution cipher. Returns the best decryption found
 * by frequency-seeded, trigram-scored simulated annealing with a greedy polish.
 * Deterministic for a given (text, options). Empty / all-symbol input yields the
 * input echoed back with an identity key and zero score — never throws.
 */
export function solveSubstitution(text: string, opts: SolveOptions = {}): SubstitutionSolution {
  // Clamp `runs` to a finite, bounded integer: a non-finite (NaN/Infinity) or huge
  // value would otherwise skip annealing (NaN) or hang the loop (Infinity).
  const requestedRuns = opts.runs ?? DEFAULT_RUNS;
  const runs = Number.isFinite(requestedRuns)
    ? Math.min(MAX_RUNS, Math.max(1, Math.floor(requestedRuns)))
    : DEFAULT_RUNS;
  const baseSeed = (opts.seed ?? 0x9e3779b9) >>> 0;

  const allLetters = lettersOf(text);

  // Nothing to anneal on — echo input back with an identity key.
  if (allLetters.length < 3) {
    return { plaintext: text, key: IDENTITY_KEY, score: 0, letters: allLetters.length, runs: 0 };
  }

  const counts = new Array(26).fill(0);
  for (const v of allLetters) counts[v]++;

  // Cap the stream that feeds scoring (DoS guard); keep the natural order.
  const cipher = Int8Array.from(allLetters.length > MAX_SCORE_LEN ? allLetters.slice(0, MAX_SCORE_LEN) : allLetters);

  const seedKey = frequencySeedKey(counts);

  // Candidate 0: the greedy frequency seed — fast, and already optimal on plain
  // long English, so the final answer is never worse than a pure hill-climb.
  let bestKey = seedKey.slice();
  let bestScore = climb(cipher, bestKey);

  // Annealing runs, each from its own seeded RNG (decorrelated, deterministic).
  for (let r = 0; r < runs; r++) {
    const rng = mulberry32((baseSeed + r * 0x85ebca6b) | 0);
    const start = seedKey.slice();
    if (r > 0) shuffle(start, rng); // run 0 anneals from the frequency seed itself
    const candidate = anneal(cipher, start, rng);
    climb(cipher, candidate);
    const score = scoreKey(cipher, candidate);
    if (score > bestScore) {
      bestScore = score;
      bestKey = candidate;
    }
  }

  const key = keyToString(bestKey);
  const plaintext = decodeWithKey(text, key);
  return {
    plaintext,
    key,
    // Fitness of the FULL decoded plaintext (not just the capped stream).
    score: scoreText(plaintext),
    letters: allLetters.length,
    runs,
  };
}
