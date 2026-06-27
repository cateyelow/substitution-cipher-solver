import { test } from "node:test";
import assert from "node:assert/strict";

import {
  solveSubstitution,
  decodeWithKey,
  scoreText,
  letterCounts,
  MIN_LETTERS,
} from "../src/solver.ts";

// Ordinary English prose, long enough that letter frequencies and trigrams are
// well-determined — the realistic case a cryptogram solver targets.
const PLAINTEXT =
  "The art of secret writing has fascinated people for many centuries, and the " +
  "methods used to hide a message have grown steadily more clever over time. A " +
  "simple shift of the alphabet was once enough to puzzle a casual reader, but " +
  "scholars soon learned to count how often each letter appeared and to guess " +
  "the hidden pattern from that alone. The keyword cipher answered this attack " +
  "by changing the shift at every step, so that the same letter could stand for " +
  "several different ones across the whole of the text. For a long while this " +
  "idea seemed quite unbreakable, and it earned a rather proud nickname among " +
  "those who studied codes and their many curious little secrets.";

// A fixed scrambled alphabet used as the ENCRYPTION key: encKey[plainIndex] is
// the cipher letter that plain letter stands in for (A->Q, B->W, …).
const ENC_KEY = "QWERTYUIOPASDFGHJKLZXCVBNM";

const A = 65;
const LOWER_A = 97;

/** Encrypt with a plain->cipher alphabet; preserves case + non-letters. */
function encode(plain: string, encKey: string): string {
  let out = "";
  for (let i = 0; i < plain.length; i++) {
    const c = plain.charCodeAt(i);
    if (c >= A && c <= A + 25) out += encKey[c - A];
    else if (c >= LOWER_A && c <= LOWER_A + 25) out += encKey[c - LOWER_A].toLowerCase();
    else out += plain[i];
  }
  return out;
}

/** Invert a permutation alphabet (plain->cipher becomes cipher->plain). */
function invert(key: string): string {
  const out = new Array(26).fill("");
  for (let p = 0; p < 26; p++) out[key.charCodeAt(p) - A] = String.fromCharCode(p + A);
  return out.join("");
}

const onlyLetters = (s: string) => s.replace(/[^A-Za-z]/g, "").toUpperCase();

/** Fraction of letter positions that match between two texts of equal letters. */
function accuracy(a: string, b: string): number {
  const x = onlyLetters(a);
  const y = onlyLetters(b);
  const n = Math.min(x.length, y.length);
  if (n === 0) return 0;
  let same = 0;
  for (let i = 0; i < n; i++) if (x[i] === y[i]) same++;
  return same / n;
}

test("decodeWithKey: identity key returns the text unchanged", () => {
  const id = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  assert.equal(decodeWithKey("Hello, World! 123", id), "Hello, World! 123");
});

test("decodeWithKey: an invalid key leaves the text unchanged (no throw)", () => {
  assert.equal(decodeWithKey("abc", "TOO SHORT"), "abc");
  assert.equal(decodeWithKey("abc", "AABCDEFGHIJKLMNOPQRSTUVWXYZ"), "abc"); // 27 chars
});

test("encode/decode round-trip with the inverse key restores the original", () => {
  const ct = encode(PLAINTEXT, ENC_KEY);
  const restored = decodeWithKey(ct, invert(ENC_KEY));
  assert.equal(restored, PLAINTEXT);
});

test("scoreText: real English scores far higher than a shuffled cipher", () => {
  const ct = encode(PLAINTEXT, ENC_KEY);
  assert.ok(scoreText(PLAINTEXT) > scoreText(ct), "plaintext must out-score its cipher");
});

test("scoreText: under three letters scores zero (no triples)", () => {
  assert.equal(scoreText("hi"), 0);
  assert.equal(scoreText("!!"), 0);
});

test("solveSubstitution recovers the plaintext from a cryptogram", () => {
  const ct = encode(PLAINTEXT, ENC_KEY);
  const sol = solveSubstitution(ct);
  const acc = accuracy(sol.plaintext, PLAINTEXT);
  assert.ok(acc >= 0.95, `expected >=95% letter accuracy, got ${(acc * 100).toFixed(1)}%`);
  // Common words should surface in the recovered plaintext.
  const low = sol.plaintext.toLowerCase();
  assert.ok(low.includes("cipher") && low.includes("the"), "recovered text should read as English");
});

test("solveSubstitution recovers a key that is the inverse of the encryption key", () => {
  const ct = encode(PLAINTEXT, ENC_KEY);
  const sol = solveSubstitution(ct);
  // Letters that actually appear in the ciphertext must map back correctly.
  const counts = letterCounts(ct);
  const want = invert(ENC_KEY);
  let matched = 0;
  let present = 0;
  for (let c = 0; c < 26; c++) {
    if (counts[c] === 0) continue;
    present++;
    if (sol.key[c] === want[c]) matched++;
  }
  assert.ok(matched / present >= 0.95, `key recovery ${matched}/${present}`);
});

test("solveSubstitution cracks a realistic short cryptogram (annealing escapes local optima)", () => {
  // ~120 letters — a single-quote cryptogram. A plain greedy hill-climb stalls
  // near 25%; simulated annealing must reach the true reading. Guards the search.
  const quote =
    "The only way to do great work is to love what you do. " +
    "If you have not found it yet, keep looking, and do not settle.";
  const sol = solveSubstitution(encode(quote, ENC_KEY));
  const acc = accuracy(sol.plaintext, quote);
  assert.ok(acc >= 0.85, `expected >=85% on a short cryptogram, got ${(acc * 100).toFixed(1)}%`);
});

test("solveSubstitution is deterministic — same input, same output", () => {
  const ct = encode(PLAINTEXT, ENC_KEY);
  const a = solveSubstitution(ct);
  const b = solveSubstitution(ct);
  assert.equal(a.key, b.key);
  assert.equal(a.plaintext, b.plaintext);
  assert.equal(a.score, b.score);
});

test("solveSubstitution clamps a non-finite or huge `runs` (no hang, finite runs)", () => {
  // Regression: Infinity used to spin the run loop forever and NaN reported
  // runs: NaN while skipping annealing. Both must resolve to a finite, bounded
  // count, and a huge finite value must be capped (MAX_RUNS = 50).
  const ct = encode("the quick brown fox jumps over the lazy dog", ENC_KEY);
  for (const bad of [Infinity, NaN, 1e9, -5]) {
    const r = solveSubstitution(ct, { runs: bad });
    assert.ok(Number.isFinite(r.runs), `runs must be finite for input ${bad}, got ${r.runs}`);
    assert.ok(r.runs >= 1 && r.runs <= 50, `runs must be within [1,50], got ${r.runs}`);
    assert.equal(typeof r.plaintext, "string");
  }
});

test("solveSubstitution preserves case and punctuation of the ciphertext", () => {
  const ct = encode("Hello, World!", ENC_KEY);
  const sol = solveSubstitution(ct + " " + encode(PLAINTEXT, ENC_KEY));
  // Structure (comma, space, bang) is positionally preserved regardless of solve quality.
  assert.equal(sol.plaintext[5], ",");
  assert.equal(sol.plaintext[6], " ");
  assert.equal(sol.plaintext[12], "!");
});

test("empty and all-symbol input never throw and echo back", () => {
  for (const s of ["", "   ", "12345 !!! ---", "你好"]) {
    const sol = solveSubstitution(s);
    assert.equal(sol.plaintext, s);
    assert.equal(sol.letters, 0);
  }
});

test("very short input is handled without throwing", () => {
  const sol = solveSubstitution("Hi there");
  assert.ok(sol.letters < MIN_LETTERS);
  assert.equal(typeof sol.plaintext, "string");
});

test("letterCounts counts A–Z case-insensitively and ignores other chars", () => {
  const counts = letterCounts("aAbB! 9z");
  assert.equal(counts[0], 2); // a/A
  assert.equal(counts[1], 2); // b/B
  assert.equal(counts[25], 1); // z
  assert.equal(counts.reduce((s, n) => s + n, 0), 5);
});

test("a very long ciphertext is solved within the DoS cap without throwing", () => {
  // Repeat the cipher to ~12k letters; the scorer must cap its work, not hang.
  const ct = encode(PLAINTEXT, ENC_KEY).repeat(20);
  const sol = solveSubstitution(ct);
  assert.ok(sol.letters > 3000, "all letters are counted even past the scoring cap");
  assert.ok(accuracy(sol.plaintext, PLAINTEXT.repeat(20)) >= 0.95, "still solves from the capped stream");
});
