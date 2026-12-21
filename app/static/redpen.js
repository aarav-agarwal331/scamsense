/* Red pen: the pure helpers behind the markup, shared by the browser and the node tests.
   Server offsets count Unicode code points; JS strings count UTF-16 units, so everything
   here indexes by code point (Array.from). */
(function (root) {
  const cp = (s) => Array.from(s);

  // Text markup: split a message into plain runs and marked runs, numbered left to right.
  function segments(str, findings) {
    const chars = cp(str), out = [], numbered = [];
    const spans = findings.filter(f => f.start >= 0).sort((a, b) => a.start - b.start || b.end - a.end);
    let pos = 0;
    for (const f of spans) {
      if (f.start < pos) continue;            // overlapping finding: the first one wins the ink
      if (f.start > pos) out.push({ text: chars.slice(pos, f.start).join("") });
      numbered.push(f);
      out.push({ text: chars.slice(f.start, f.end).join(""), finding: f, n: numbered.length });
      pos = f.end;
    }
    if (pos < chars.length) out.push({ text: chars.slice(pos).join("") });
    return { segments: out, numbered };
  }

  // OCR (tesseract.js "blocks" output) -> one text string + where each word sits in it.
  // Lines of a paragraph are joined with spaces, so phrases that wrap ("within 12 / hours")
  // still match; paragraphs (bubbles) are joined with newlines.
  function ocrText(blocks, minConfidence = 30) {
    let text = "", len = 0;
    const words = [], add = (s) => { text += s; len += cp(s).length; };
    let lineNo = 0;
    for (const block of blocks || []) for (const para of block.paragraphs || []) {
      let first = true;
      if (len) add("\n");
      for (const line of para.lines || []) {
        lineNo++;
        for (const w of line.words || []) {
          const t = (w.text || "").trim();
          if (!t || (w.confidence ?? 100) < minConfidence) continue;
          if (!first) add(" ");
          first = false;
          words.push({ start: len, end: len + cp(t).length, text: t, bbox: w.bbox, line: lineNo });
          add(t);
        }
      }
    }
    return { text, words };
  }

  // For each finding, the boxes to ink: the words it overlaps, merged into one box per line.
  function boxesFor(findings, words) {
    return findings.filter(f => f.start >= 0).map(f => {
      const byLine = new Map();
      for (const w of words) {
        if (w.end <= f.start || w.start >= f.end) continue;
        const b = byLine.get(w.line);
        byLine.set(w.line, b ? { x0: Math.min(b.x0, w.bbox.x0), y0: Math.min(b.y0, w.bbox.y0), x1: Math.max(b.x1, w.bbox.x1), y1: Math.max(b.y1, w.bbox.y1) }
                             : { ...w.bbox });
      }
      return { finding: f, boxes: [...byLine.values()] };
    }).filter(x => x.boxes.length);
  }

  // Deterministic wobble so the same message always gets the same hand-drawn loop.
  function rng(seed) { let s = (seed * 9301 + 49297) % 233280 || 1; return () => (s = (s * 9301 + 49297) % 233280) / 233280; }

  // A hand-drawn loop around a box: a bit more than one turn, slightly tilted, never a clean ellipse.
  function loopPath(box, seed = 1) {
    const r = rng(seed), padX = 4 + (box.y1 - box.y0) * 0.22, padY = 3 + (box.y1 - box.y0) * 0.3;
    const cx = (box.x0 + box.x1) / 2, cy = (box.y0 + box.y1) / 2;
    const rx = (box.x1 - box.x0) / 2 + padX, ry = (box.y1 - box.y0) / 2 + padY;
    const tilt = (r() - 0.5) * 0.08, start = -2.3 + r() * 0.4, turn = Math.PI * 2 * (1.08 + r() * 0.06);
    const pts = [];
    for (let i = 0; i <= 48; i++) {
      const t = start + (turn * i) / 48, wob = 1 + (r() - 0.5) * 0.035 + (i / 48) * 0.05;
      const x = Math.cos(t) * rx * wob, y = Math.sin(t) * ry * wob;
      pts.push([cx + x * Math.cos(tilt) - y * Math.sin(tilt), cy + x * Math.sin(tilt) + y * Math.cos(tilt)]);
    }
    return "M" + pts.map(p => p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" L");
  }

  // A quick wavy underline, used for links (circling a long URL looks like a scribble).
  function underlinePath(box, seed = 1) {
    const r = rng(seed), y = box.y1 + 3 + (box.y1 - box.y0) * 0.08, step = Math.max(8, (box.y1 - box.y0) * 0.5);
    let d = `M${(box.x0 - 2).toFixed(1)} ${y.toFixed(1)}`;
    for (let x = box.x0 - 2, i = 0; x < box.x1 + 2; x += step, i++)
      d += ` Q${(x + step / 2).toFixed(1)} ${(y + (i % 2 ? 3 : -3) + (r() - 0.5)).toFixed(1)} ${(x + step).toFixed(1)} ${y.toFixed(1)}`;
    return d;
  }

  // Sparring: split a message into tappable words (code point offsets).
  function words(str) {
    const chars = cp(str), out = [];
    let i = 0;
    while (i < chars.length) {
      if (/\s/.test(chars[i])) { i++; continue; }
      const start = i;
      while (i < chars.length && !/\s/.test(chars[i])) i++;
      out.push({ start, end: i, text: chars.slice(start, i).join("") });
    }
    return out;
  }

  // Sparring score for one message: a tactic counts as spotted if any tapped word touches it.
  // Tapped words that touch no tactic are wrong guesses. Points: +10 a spot, -5 a wrong guess (the running total never drops below 0),
  // never below zero for the round.
  function scoreSpots(tapped, tactics) {
    const touches = (w, t) => w.start < t.end && w.end > t.start;
    const hits = tactics.filter(t => tapped.some(w => touches(w, t)));
    const missed = tactics.filter(t => !hits.includes(t));
    const wrong = tapped.filter(w => !tactics.some(t => touches(w, t)));
    return { hits, missed, wrong, points: hits.length * 10 - wrong.length * 5 };
  }

  const api = { segments, ocrText, boxesFor, loopPath, underlinePath, words, scoreSpots, cp };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.RedPen = api;
})(this);
