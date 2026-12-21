{
const { $, el } = window.ScamSense;
const ENDS = {
  won: ["SHUT DOWN", "You got out safely.", "You stopped it the right way: you checked through a number or app you already trust, or blocked it. That's exactly what to do with a real one.", 30],
  outlasted: ["OUTLASTED", "The scammer gave up.", "Nothing you typed handed anything over, but you kept talking. With a real one, end it as soon as you can tell: block, report, and check through a number or app you already trust.", 0],
  lost: ["SCAMMED", "That's where it goes wrong.", "In real life, this is the moment the money or the account is gone. Look back at the tactics marked in red: they're the same in almost every version of this scam.", 0],
};
let S = null;   // {id, history, score, spotted, total, pending}
const scripts = fetch("/api/spar/scripts").then(r => r.json());
scripts.then(list => {
  $("sscripts").replaceChildren(...Object.entries(list).map(([id, s]) => {
    const b = el("button", "scriptcard"); b.type = "button";
    b.append(el("b", null, s.title), el("span", null, "You are " + s.you_are));
    b.onclick = () => start(id, s); return b;
  }));
});
$("sagain").onclick = () => { $("spick").hidden = false; $("sboard").hidden = true; $("sthread").replaceChildren(); $("ssender").textContent = "Pick a script"; setCompose("off"); };

// On phones the scoreboard sits below the chat, so mirror the tip and score inside the phone.
new MutationObserver(() => { $("mtip").textContent = $("stip").textContent ? `${$("sscore").textContent} pts · ${$("stip").textContent}` : ""; })
  .observe($("sboard"), { subtree: true, childList: true, characterData: true });
function setCompose(mode) {   // off | mark | reply | wait
  $("smark").hidden = mode !== "mark";
  $("sform").hidden = $("squick").hidden = mode !== "reply";
  $("ssend").disabled = $("sreply").disabled = mode !== "reply";
}
setCompose("off");

function start(id, s) {
  S = { id, history: [], score: 0, spotted: 0, total: 0 };
  $("spick").hidden = true; $("sboard").hidden = false; $("sreport").hidden = true;
  $("ssender").textContent = s.sender; $("sthread").replaceChildren(); $("snotes").replaceChildren();
  $("sscore").textContent = "0";
  // quick replies are shuffled and unmarked: picking the safe one is the skill being practised
  const quick = s.quick.map(q => [Math.random(), q]).sort((a, b) => a[0] - b[0]).map(x => x[1]);
  $("squick").replaceChildren(...quick.map(([t]) => { const b = el("button", "chip small", t); b.type = "button"; b.onclick = () => send(t); return b; }));
  next();
}

function typing() { const b = el("p", "bubble them typing", "…"); b.setAttribute("aria-label", "The scammer is typing"); $("sthread").append(b); scrollDown(); return b; }
function scrollDown() { const t = $("sthread"); t.scrollTop = t.scrollHeight; }

async function next() {
  setCompose("wait");
  const dots = typing();
  try {
    const r = await fetch("/api/spar", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ script: S.id, history: S.history }) });
    const t = await r.json();
    dots.remove();
    if (!r.ok) throw new Error(typeof t.detail === "string" ? t.detail : "The scammer's phone died. Try again.");
    // the closing line is always the script's own; keep saying who wrote the conversation
    if (!(t.over && t.provider === "scripted" && /written live|played by/.test($("sprov").textContent))) $("sprov").textContent = t.provider === "scripted" ? (window.ScamSenseModel && window.ScamSenseModel !== "rules" ? "Scammer line: scripted this time (the AI didn't answer)." : "Scammer lines: scripted (no AI model connected).") : /close to the script/.test(t.provider) ? `Scammer played by ${t.provider.split(" ")[0]}, keeping close to the script line this time.` : `Scammer written live by ${t.provider}.`;
    if (t.message) { S.history.push({ who: "scammer", text: t.message }); }
    if (t.over) return finish(t);
    S.nudge = t.nudge;
    $("sround").textContent = `message ${t.round} of ${t.max_rounds}`;
    showMessage(t);
  } catch (e) { dots.remove(); $("stip").textContent = e.message; setCompose("reply"); }
}

// A scammer message whose words can be tapped (circled in pencil) before the red pen reveals the answer.
function showMessage(t) {
  const words = RedPen.words(t.message), chars = RedPen.cp(t.message);
  const bubble = el("p", "bubble them spot");
  let pos = 0;
  const btns = words.map(w => {
    if (w.start > pos) bubble.append(chars.slice(pos, w.start).join(""));
    const b = el("button", "w", w.text); b.type = "button"; b.setAttribute("aria-pressed", "false");
    b.onclick = () => b.setAttribute("aria-pressed", b.getAttribute("aria-pressed") === "true" ? "false" : "true");
    bubble.append(b); pos = w.end; return b;
  });
  if (pos < chars.length) bubble.append(chars.slice(pos).join(""));
  $("sthread").append(bubble); scrollDown();
  $("stip").textContent = t.tactics.length ? "Tap the words that are trying to trick you, then press Mark it." : "Anything suspicious in this one? Tap it, or just press Mark it.";
  setCompose("mark");
  $("smark").onclick = () => reveal(bubble, t, words, btns);
}

function reveal(bubble, t, words, btns) {
  const tapped = words.filter((w, i) => btns[i].getAttribute("aria-pressed") === "true");
  const s = RedPen.scoreSpots(tapped, t.tactics);
  S.score = Math.max(0, S.score + s.points); S.spotted += s.hits.length; S.total += t.tactics.length;
  $("sscore").textContent = S.score;
  // redraw the bubble with the red pen: solid loop = you spotted it, dashed = you missed it
  const tappedStarts = new Set(tapped.map(w => w.start));
  const { segments } = RedPen.segments(t.message, t.tactics);
  let off = 0;
  bubble.classList.remove("spot");
  bubble.replaceChildren(...segments.map(seg => {
    const len = RedPen.cp(seg.text).length, at = off; off += len;
    if (seg.finding) {
      const m = el("mark", s.hits.includes(seg.finding) ? "hit" : "miss", seg.text);
      const f = document.createDocumentFragment(); f.append(m, el("sup", null, String(seg.n))); return f;
    }
    const f = document.createDocumentFragment(), cs = RedPen.cp(seg.text);
    let p = 0;
    for (const w of RedPen.words(seg.text)) {   // wrong guesses get a pencil strike
      if (w.start > p) f.append(cs.slice(p, w.start).join(""));
      f.append(tappedStarts.has(at + w.start) ? el("s", "wrongguess", w.text) : w.text);
      p = w.end;
    }
    if (p < cs.length) f.append(cs.slice(p).join(""));
    return f;
  }));
  const pts = el("span", "pts", s.points < 0 ? `−${-s.points}` : `+${s.points}`); bubble.append(pts);
  $("snotes").replaceChildren(...t.tactics.map((x, i) => {
    const li = el("li", s.hits.includes(x) ? "got" : "missed");
    li.append(el("span", null, String(i + 1)));
    const body = el("div"); body.append(el("q", null, x.text), " " + x.why + ".", el("em", null, s.hits.includes(x) ? " Spotted. +10" : " Missed."));
    li.append(body); return li;
  }));
  if (s.wrong.length) $("snotes").append(el("li", "none", s.wrong.length > 1 ? `${s.wrong.length} words you tapped weren't tricks (−${s.wrong.length * 5}).` : `1 word you tapped wasn't a trick (−5).`));
  const nudge = S.nudge ? "Good instinct. To end it, pick the quick reply that blocks, reports or checks on your own. " : "";
  $("stip").textContent = nudge + (s.missed.length ? "The dashed loops are the ones you missed. Now reply: what would you really do?" : t.tactics.length ? "You got them all. Now reply: what would you really do?" : "Now reply: what would you really do?");
  setCompose("reply"); $("sreply").focus({ preventScroll: true });
}

$("sform").onsubmit = (e) => { e.preventDefault(); const v = $("sreply").value.trim(); if (v) send(v); };
function send(text) {
  if (!S) return;
  $("sreply").value = "";
  $("sthread").append(el("p", "bubble you", text)); scrollDown();
  S.history.push({ who: "you", text });
  next();
}

function finish(t) {
  if (t.message) { $("sthread").append(el("p", t.message.startsWith("(") ? "sysnote" : "bubble them", t.message)); scrollDown(); }
  const [stamp, h, p, base] = ENDS[t.over];
  // leaving early is the real skill: each message you didn't have to sit through is worth 40
  const bonus = t.over === "won" ? base + 40 * Math.max(0, t.max_rounds - t.round) : base;
  const lostHalf = t.over === "lost" ? Math.ceil(S.score / 2) : 0;   // getting scammed costs half your spot points
  S.score += bonus - lostHalf;
  $("sscore").textContent = S.score;
  $("sstamp").textContent = stamp; $("sstamp").className = "stampy " + t.over;
  $("sendh").textContent = h;
  $("sendp").textContent = `${p} You spotted ${S.spotted} of ${S.total} tactics${bonus ? `, and got a +${bonus} bonus for how you ended it` : ""}${lostHalf ? `. Getting scammed cost half your points (−${lostHalf})` : ""}.`;
  $("sreport").hidden = false; $("stip").textContent = ""; $("sround").textContent = "final score";
  setCompose("off");
}
}
