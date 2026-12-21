{
const $ = (id) => document.getElementById(id);
const EXAMPLES = [
  "USPS: Your package is on hold due to an incomplete address. Update within 24 hours or it will be returned: https://usps-redelivery.top/track",
  "Hi grandma it's me!! I got a new number. I'm in trouble and need $500 in Apple gift cards today, please don't tell mom",
  "Congrats! You've been selected for 10,000 FREE Robux! Claim your reward before it expires: roblox-gift.xyz/claim and log in with your password",
  "Hello, we are recruiting for a part-time job, work from home and earn $300 per day. Reply YES and send your SSN to get started.",
  "hey are we still on for pizza at 6? bring the board game",
];
const STAMP = { scam: "SCAM", suspicious: "CAREFUL", safe: "LOOKS OK" };
const HEAD = { scam: "This is almost certainly a scam.", suspicious: "Be careful with this one.", safe: "Nothing here looks like a scam." };
const OCR = "/vendor/tesseract/";   // tesseract.js 7 + English data, served from our own server (no CDN)
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
const SVG = (tag, attrs) => { const n = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const k in attrs) n.setAttribute(k, attrs[k]); return n; };
window.ScamSense = { $, el, SVG };

fetch("/api/health").then(r => r.json()).then(h => {
  window.ScamSenseModel = h.provider;
  $("provider").textContent = h.provider === "rules" ? "No AI model connected: verdicts come from our rule checks only." : `Verdicts written by ${h.provider}, from our rule checks.`;
});

// on a phone the samples sit below the result: bring the inked message into view
const toPhone = () => { if (matchMedia("(max-width: 860px)").matches) document.querySelector(".phone").scrollIntoView({ behavior: "smooth", block: "start" }); };
document.querySelectorAll(".chip[data-ex]").forEach(b => b.onclick = () => { $("msg").value = EXAMPLES[+b.dataset.ex]; toPhone(); checkText(); });
document.querySelectorAll(".chip[data-shot]").forEach(b => b.onclick = async () => {
  toPhone();
  const blob = await (await fetch(`samples/${b.dataset.shot}.png`)).blob();
  checkImage(blob);
});
$("form").onsubmit = (e) => { e.preventDefault(); checkText(); };
$("msg").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); checkText(); } });
$("file").onchange = () => { const f = $("file").files[0]; if (f) checkImage(f); $("file").value = ""; };

// Screenshots can be dropped on the phone or pasted anywhere on the page.
const screen = $("screen");
["dragenter", "dragover"].forEach(t => screen.addEventListener(t, (e) => { e.preventDefault(); screen.classList.add("over"); }));
["dragleave", "drop"].forEach(t => screen.addEventListener(t, () => screen.classList.remove("over")));
screen.addEventListener("drop", (e) => { e.preventDefault(); const f = [...e.dataTransfer.files].find(f => f.type.startsWith("image/")); if (f) checkImage(f); });
document.addEventListener("paste", (e) => {
  const item = [...(e.clipboardData?.items || [])].find(i => i.type.startsWith("image/"));
  if (item) { e.preventDefault(); checkImage(item.getAsFile()); }
});

function busy(on, label = "…") { $("go").disabled = on; $("go").textContent = on ? label : "Check"; }

async function postCheck(text, quick) {
  const r = await fetch("/api/check" + (quick ? "?quick=1" : ""), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }) });
  const body = await r.json();
  if (!r.ok) throw new Error(typeof body.detail === "string" ? body.detail : "Couldn't check that message.");
  return body;
}

// The rule check answers in milliseconds and the model can take a few seconds, so show the
// red pen right away and let the model's verdict replace it when it arrives.
let ticket = 0;
async function checkBoth(text, words) {
  const mine = ++ticket;
  const full = postCheck(text);
  let quick = null;
  if (window.ScamSenseModel !== "rules") {
    try {
      quick = await postCheck(text, true);
      if (mine === ticket) { await render(text, quick, false, words); $("provider").textContent = "Red pen from our rule checks. The AI is double-checking the verdict…"; $("notes").classList.add("pending"); }
    } catch {}
  }
  let body;
  try { body = await full; }
  catch (e) {
    if (!quick) throw e;
    if (mine !== ticket) return;
    $("notes").classList.remove("pending");     // keep the rule check and say plainly that the AI didn't answer
    await render(text, quick, false, words, true);
    $("provider").textContent = "The AI check didn't answer this time, so this is our rule check alone. It can miss new wording: when in doubt, check another way.";
    return;
  }
  if (mine !== ticket) return;
  $("notes").classList.remove("pending");
  await render(text, body, false, words, true);
  $("provider").textContent = /busy|unavailable/.test(body.provider) ? "The AI didn't answer this time (it's busy, or this demo's free AI credit ran out), so this verdict is our rule check alone. It can miss new wording: when in doubt, check another way." :
    body.provider.startsWith("rules") ? "No AI model connected: verdicts come from our rule checks only." : `Verdict by the AI (${body.provider}), checked against our rule checks.`;
}

async function checkText() {
  const text = $("msg").value.trim();
  if (!text) { $("msg").focus(); return; }
  busy(true); setReading("Checking it over…"); showText();
  try { const p = checkBoth(text); $("msg").value = ""; setTimeout(() => setReading(""), 400); await p; }
  catch (e) { $("summary").textContent = e.message; $("why").textContent = ""; }
  finally { busy(false); setReading(""); }
}

// ---------- screenshots ----------
let ocrWorker = null;
function loadScript(src) {
  return new Promise((ok, fail) => { const s = el("script"); s.src = src; s.onload = ok; s.onerror = () => fail(new Error("Couldn't load the screenshot reader. Paste the text instead.")); document.head.append(s); });
}
async function reader(onProgress) {
  if (!window.Tesseract) await loadScript(OCR + "tesseract.min.js");
  if (!ocrWorker) ocrWorker = await Tesseract.createWorker("eng", 1, { workerPath: OCR + "worker.min.js", corePath: OCR, langPath: OCR + "lang", logger: (m) => m.status === "recognizing text" && onProgress(m.progress) });
  return ocrWorker;
}

async function checkImage(file) {
  if (file.size > 12e6) { $("summary").textContent = "That image is too big. Try a normal phone screenshot."; return; }
  const url = URL.createObjectURL(file);
  showShot(url);
  setReading("Reading the screenshot…");
  busy(true, "Reading");
  try {
    const w = await reader((p) => setReading(`Reading the screenshot… ${Math.round(p * 100)}%`));
    const { data } = await w.recognize(file, {}, { blocks: true });
    const { text, words } = RedPen.ocrText(data.blocks);
    if (!text.trim()) throw new Error("We couldn't find any words in that picture. Try a sharper screenshot, or paste the text.");
    setReading("Checking the words…");
    setReading("");
    await checkBoth(text.slice(0, 5000), words);
  } catch (e) { setReading(""); $("summary").textContent = e.message; }
  finally { busy(false); }
}

function setReading(msg) { $("reading").hidden = !msg; $("reading").textContent = msg; }
function showShot(url) {
  $("bubble").hidden = true; $("shot").hidden = false; $("stamp").hidden = true;
  $("ink").replaceChildren(); $("shotImg").src = url; $("sender").textContent = "Your screenshot";
}
function showText() {
  $("bubble").hidden = false; $("shot").hidden = true; $("readBox").hidden = true;
  $("sender").textContent = "Unknown number";
}

// Ink the screenshot: a hand-drawn loop (or underline, for links) around each finding,
// drawn on one stroke at a time so it reads like someone marking it up.
function inkScreenshot(text, findings, words) {
  const img = $("shotImg"), svg = $("ink");
  const draw = () => {
    const W = img.naturalWidth, H = img.naturalHeight, k = W / img.clientWidth;
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.replaceChildren(); svg.classList.remove("still");
    // same numbering as the text view: reading order, overlapping findings dropped
    const hits = RedPen.boxesFor(RedPen.segments(text, findings).numbered, words);
    hits.forEach((h, i) => {
      h.boxes.forEach((b, j) => {
        const d = h.finding.kind === "link" ? RedPen.underlinePath(b, i * 7 + j + 1) : RedPen.loopPath(b, i * 7 + j + 1);
        const p = SVG("path", { d, class: "stroke", "stroke-width": (2.6 * k).toFixed(1) });
        svg.append(p);
        const len = p.getTotalLength();
        p.style.strokeDasharray = len; p.style.strokeDashoffset = len;
        p.style.animationDelay = `${(i * 0.32 + j * 0.12).toFixed(2)}s`;
      });
      const last = h.boxes[h.boxes.length - 1];
      const t = SVG("text", { x: (last.x1 + 1 * k).toFixed(0), y: (last.y0 + 3 * k).toFixed(0), "font-size": (14 * k).toFixed(0),
                              class: "num", "stroke-width": (3 * k).toFixed(1) });
      t.textContent = String(i + 1); t.style.animationDelay = `${(i * 0.32 + 0.25).toFixed(2)}s`;
      svg.append(t);
    });
    return hits.map(h => h.finding);
  };
  return img.complete && img.naturalWidth ? draw() : new Promise(ok => img.onload = () => ok(draw()));
}

async function render(text, { verdict: v, analysis: a }, isExample, words, again) {
  $("exampleNote").hidden = !isExample;
  let numbered;
  if (words) {
    numbered = await inkScreenshot(text, a.findings, words);
    if (again) $("ink").classList.add("still");
    $("readBox").hidden = false; $("readText").textContent = text;
  } else {
    const { segments, numbered: nb } = RedPen.segments(text, a.findings);
    $("bubble").replaceChildren(...segments.map(s => {
      if (!s.finding) return document.createTextNode(s.text);
      const m = el("mark", s.finding.kind === "link" ? "link" : "", s.text); m.title = s.finding.why;
      const f = document.createDocumentFragment(); f.append(m, el("sup", null, String(s.n))); return f;
    }));
    numbered = nb;
  }
  // the rules alone can only say they found nothing they know, not that a message is safe
  const rulesOnly = v.risk === "safe" && /rule check only/.test(v.scam_type || "");
  // while the AI is still reading, a clean rule check must not look like a green light
  const waiting = rulesOnly && !again && !isExample && window.ScamSenseModel !== "rules";
  $("stamp").hidden = false; $("stamp").className = "stamp " + (waiting ? "checking" : v.risk); $("stamp").textContent = waiting ? "CHECKING" : rulesOnly ? "NO SIGNS" : STAMP[v.risk];
  document.querySelector(".alert").hidden = waiting;
  $("stamp").style.animation = "none"; void $("stamp").offsetWidth; $("stamp").style.animation = "";
  $("summary").textContent = waiting ? "Still checking." : rulesOnly ? "No scam signs we know of." : HEAD[v.risk];
  // models like to open by repeating the verdict ("This is a scam."); the headline already says it
  $("why").textContent = v.summary.replace(/^(this (message )?(is|looks like|appears to be) (almost certainly |very likely |likely |probably |definitely )?(a scam|safe|suspicious|fine|legitimate)[^.!]*[.!]\s*)/i, "") || v.summary;
  if (waiting) $("why").textContent = "Our quick checks found nothing they know of. The AI is still reading it, so hold off on tapping or replying for a moment.";
  $("type").textContent = v.scam_type && !/^(none|unknown)/i.test(v.scam_type) ? "Looks like: " + v.scam_type : "";
  const sc = a.script;
  $("script").hidden = !(sc && v.risk !== "safe" && sc.strength >= 2);
  if (sc) { $("scriptName").textContent = sc.name; $("scriptWhy").textContent = sc.explain; }
  $("type").hidden = !$("script").hidden;   // the script match says it better than the model's label
  // numbered notes match the red numbers on the message; link warnings get the full reason
  const seen = new Map();   // kind -> the note number that explained it first
  const notes = numbered.map((f, i) => {
    const li = el("li"); li.append(el("span", null, String(i + 1)));
    const body = el("div");
    if (seen.has(f.kind) && f.kind !== "link") { body.append(el("q", null, f.text), ` Same trick as ${seen.get(f.kind)}.`); li.classList.add("again"); li.append(body); return li; }
    seen.set(f.kind, i + 1);
    body.append(el("q", null, f.text), " " + f.why.replace(/^Suspicious link: it /, "This link ") + ".");
    if (f.kind === "link" && !isExample) {
      const b = el("button", "linkish xbtn", "X-ray where it goes"); b.type = "button";
      b.onclick = () => window.ScamSense.xray(f.text); body.append(b);
    }
    li.append(body); return li;
  });
  // links with no warning still get an X-ray: a clean-looking address can redirect anywhere
  const flagged = new Set(numbered.filter(f => f.kind === "link").map(f => f.text));
  for (const u of (a.links || []).map(l => l.url).filter(u => !flagged.has(u))) {
    if (isExample) break;
    const li = el("li", "none"), b = el("button", "linkish xbtn", "X-ray where it goes"); b.type = "button";
    b.onclick = () => window.ScamSense.xray(u);
    li.append(el("q", null, u), " We found nothing wrong with this address itself. ", b); notes.push(li);
  }
  $("flags").replaceChildren(...notes);
  if (!notes.length) $("flags").replaceChildren(el("li", "none", "No red-flag words or risky links found."));
  $("todoHead").textContent = v.risk === "safe" ? "To stay safe anyway" : "Do this instead";
  $("todo").replaceChildren(...v.what_to_do.map(t => el("li", null, t)));
  $("reply").textContent = v.safe_reply;
  $("alert").textContent = v.family_alert;
  $("copy").textContent = "Copy the warning";
}

$("fixText").onclick = () => { $("msg").value = $("readText").textContent; showText(); $("msg").focus(); };
$("copy").onclick = () => navigator.clipboard.writeText($("alert").textContent).then(() => { $("copy").textContent = "Copied"; });

fetch("/api/example").then(r => r.json()).then(x => render(x.text, x, true));
}
