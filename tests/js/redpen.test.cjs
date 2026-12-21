// node --test tests/js   (no dependencies)
const test = require("node:test"), assert = require("node:assert");
const path = require("node:path"), fs = require("node:fs");
const R = require(path.join(__dirname, "../../app/static/redpen.js"));
const fixture = (n) => JSON.parse(fs.readFileSync(path.join(__dirname, "../fixtures", n + "-ocr.json"), "utf8"));

test("segments numbers marks left to right and skips overlaps", () => {
  const s = "pay now with gift cards";
  const { segments, numbered } = R.segments(s, [
    { start: 13, end: 23, kind: "payment" }, { start: 4, end: 7, kind: "urgency" }, { start: 15, end: 19, kind: "dup" }]);
  assert.deepStrictEqual(numbered.map(f => f.kind), ["urgency", "payment"]);
  assert.strictEqual(segments.map(x => x.text).join(""), s);
  assert.strictEqual(segments.find(x => x.n === 2).text, "gift cards");
});

test("segments index by code point, so emoji don't shift the ink", () => {
  const s = "🎁 free robux";            // the gift is 1 code point but 2 UTF-16 units
  const { segments } = R.segments(s, [{ start: 2, end: 6, kind: "prize" }]);
  assert.strictEqual(segments[1].text, "free");
});

test("ocrText keeps every word's offsets in sync with the text", () => {
  const { text, words } = R.ocrText(fixture("toll"));
  assert.ok(text.includes("within 12 hours"));
  assert.ok(text.includes("https://ezpass-tollservice.icu/pay"));
  const chars = Array.from(text);
  for (const w of words) assert.strictEqual(chars.slice(w.start, w.end).join(""), w.text);
});

test("ocrText drops low-confidence noise", () => {
  const blocks = [{ paragraphs: [{ lines: [{ words: [
    { text: "hi", confidence: 95, bbox: { x0: 0, y0: 0, x1: 5, y1: 5 } },
    { text: "@&", confidence: 12, bbox: { x0: 6, y0: 0, x1: 9, y1: 5 } }] }] }] }];
  assert.strictEqual(R.ocrText(blocks).text, "hi");
});

test("boxesFor merges a phrase into one box per line", () => {
  const { text, words } = R.ocrText(fixture("toll"));
  const start = Array.from(text).join("").indexOf("within 12 hours");   // ASCII here, so unit index == code point index
  const [hit] = R.boxesFor([{ start, end: start + 15, kind: "urgency" }], words);
  assert.strictEqual(hit.boxes.length, 1);
  const b = hit.boxes[0];
  assert.ok(b.x1 - b.x0 > 100 && b.y1 - b.y0 < 60, JSON.stringify(b));
});

test("boxesFor splits a phrase that wraps onto two lines", () => {
  const { text, words } = R.ocrText(fixture("robux"));
  const phrase = "username and password";
  const start = text.indexOf("password") - "username and ".length;
  assert.strictEqual(text.slice(start, start + phrase.length).replace(/\s+/g, " "), phrase);
  const [hit] = R.boxesFor([{ start, end: start + phrase.length }], words);
  assert.strictEqual(hit.boxes.length, 2);
});

test("pen paths are deterministic and stay near the box", () => {
  const box = { x0: 100, y0: 50, x1: 300, y1: 80 };
  assert.strictEqual(R.loopPath(box, 3), R.loopPath(box, 3));
  assert.notStrictEqual(R.loopPath(box, 3), R.loopPath(box, 4));
  const nums = R.loopPath(box, 3).match(/-?\d+\.\d/g).map(Number);
  const xs = nums.filter((_, i) => i % 2 === 0), ys = nums.filter((_, i) => i % 2);
  assert.ok(Math.min(...xs) > 60 && Math.max(...xs) < 340 && Math.min(...ys) > 30 && Math.max(...ys) < 100);
  assert.match(R.underlinePath(box, 1), /^M98\.0 /);
});

test("words splits on whitespace with code point offsets", () => {
  const w = R.words("hi 🎁  free robux\nnow");
  assert.deepStrictEqual(w.map(x => x.text), ["hi", "🎁", "free", "robux", "now"]);
  assert.deepStrictEqual([w[2].start, w[2].end], [6, 10]);   // the gift is one code point
});

test("scoreSpots: spots, misses, wrong guesses and the floor at zero", () => {
  const msg = "Please don't tell mom, I need gift cards today";
  const w = R.words(msg), pick = (...t) => w.filter(x => t.includes(x.text));
  const tactics = [{ start: 7, end: 21, kind: "secrecy" }, { start: 30, end: 40, kind: "payment" }, { start: 41, end: 46, kind: "urgency" }];
  const s = R.scoreSpots(pick("tell", "cards", "Please"), tactics);
  assert.deepStrictEqual(s.hits.map(t => t.kind), ["secrecy", "payment"]);
  assert.deepStrictEqual(s.missed.map(t => t.kind), ["urgency"]);
  assert.deepStrictEqual(s.wrong.map(x => x.text), ["Please"]);
  assert.strictEqual(s.points, 15);
  assert.strictEqual(R.scoreSpots(pick("Please", "I", "need"), tactics).points, -15);   // penalties carry into the total
});

test("scoreSpots: tapping every word scores less than tapping only the tricks", () => {
  const msg = "Hi this is Toll Services. You have an unpaid toll of $4.15. Pay today at the link to avoid a $50 late fee and a court date";
  const tactics = [{ start: 38, end: 49 }, { start: 60, end: 69 }, { start: 90, end: 106 }, { start: 113, end: 123 }];
  const all = R.scoreSpots(R.words(msg), tactics), just = R.words(msg).filter(w => tactics.some(t => w.start < t.end && w.end > t.start));
  assert.ok(all.points < R.scoreSpots(just, tactics).points / 2, `${all.points}`);
});
