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

fetch("/api/health").then(r => r.json()).then(h => {
  $("provider").textContent = h.provider === "rules" ? "No AI model connected: verdicts come from our rule checks only." : `Verdicts written by ${h.provider}, from our rule checks.`;
});
document.querySelectorAll(".chip").forEach(b => b.onclick = () => { $("msg").value = EXAMPLES[+b.dataset.ex]; check(); });
$("form").onsubmit = (e) => { e.preventDefault(); check(); };
$("msg").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); check(); } });

async function check() {
  const text = $("msg").value.trim();
  if (!text) { $("msg").focus(); return; }
  $("go").disabled = true; $("go").textContent = "…";
  try {
    const r = await fetch("/api/check", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }) });
    const body = await r.json();
    if (!r.ok) throw new Error(typeof body.detail === "string" ? body.detail : "Couldn't check that message.");
    render(text, body, false); $("msg").value = "";
  } catch (e) { $("summary").textContent = e.message; }
  finally { $("go").disabled = false; $("go").textContent = "Check"; }
}

function el(tag, cls, text) { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; }

// Server offsets count code points; JS strings count UTF-16 units, so index by code point.
function markup(str, findings) {
  const cps = Array.from(str), out = document.createDocumentFragment();
  const spans = findings.filter(f => f.start >= 0).sort((a, b) => a.start - b.start || b.end - a.end);
  let pos = 0, n = 0;
  const numbered = [];
  for (const f of spans) {
    if (f.start < pos) continue;
    out.append(cps.slice(pos, f.start).join(""));
    const m = el("mark", f.kind === "link" ? "link" : "", cps.slice(f.start, f.end).join(""));
    m.title = f.why; out.append(m, el("sup", null, String(++n)));
    numbered.push(f); pos = f.end;
  }
  out.append(cps.slice(pos).join(""));
  return { frag: out, numbered };
}

function render(text, { verdict: v, analysis: a }, isExample) {
  $("exampleNote").hidden = !isExample;
  const { frag, numbered } = markup(text, a.findings);
  $("bubble").replaceChildren(frag);
  $("stamp").hidden = false; $("stamp").className = "stamp " + v.risk; $("stamp").textContent = STAMP[v.risk];
  $("stamp").style.animation = "none"; void $("stamp").offsetWidth; $("stamp").style.animation = "";
  $("summary").textContent = HEAD[v.risk] + " " + v.summary.replace(/^This message has several signs of a scam\. /, "");
  $("type").textContent = v.scam_type && !/^(none|unknown)/i.test(v.scam_type) ? "Looks like: " + v.scam_type : "";
  // numbered notes match the red numbers in the bubble; link warnings get the full reason
  const seen = new Set();
  const notes = numbered.map((f, i) => {
    const li = el("li"); li.append(el("span", null, String(i + 1)));
    const body = el("div");
    if (seen.has(f.kind) && f.kind !== "link") { body.append(el("q", null, f.text), " More of the same script."); li.append(body); return li; }
    seen.add(f.kind);
    body.append(el("q", null, f.text), " " + f.why.replace(/^Suspicious link: it /, "This link ").replace(/; it /g, "; it ") + ".");
    li.append(body); return li;
  });
  $("flags").replaceChildren(...notes);
  if (!notes.length) $("flags").replaceChildren(el("li", null, "No red-flag words or risky links found."));
  $("todo").replaceChildren(...v.what_to_do.map(t => el("li", null, t)));
  $("reply").textContent = v.safe_reply;
  $("alert").textContent = v.family_alert;
  $("copy").textContent = "Copy the warning";
}
$("copy").onclick = () => navigator.clipboard.writeText($("alert").textContent).then(() => { $("copy").textContent = "Copied"; });

fetch("/api/example").then(r => r.json()).then(x => render(x.text, x, true));
}
