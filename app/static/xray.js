{
const { $, el, SVG } = window.ScamSense;
const HOW = { unwrapped: "really points to", redirect: "sends you on", "meta-refresh": "refreshes to", "js-redirect": "JavaScript sends you on (read, not run)" };
const VERDICT = {
  dangerous: ["Don't open this link.", "It ends on a page built to take your details."],
  suspicious: ["Be careful with this link.", "We found warning signs on the way."],
  unseen: ["We couldn't see where it ends up.", "The site refused to show the page to us, or didn't answer. That doesn't make it safe. Open the company's app or website yourself instead."],
  "no-signs": ["We didn't find warning signs.", "That doesn't prove it's safe. If the message pushed you to act fast, go to the company's site yourself."],
};

// tabs (shared by every mode)
const tabs = [...document.querySelectorAll('[role=tab]')];
function show(mode) {
  tabs.forEach(t => { const on = t.dataset.mode === mode; t.setAttribute("aria-selected", on); t.tabIndex = on ? 0 : -1; $("mode-" + t.dataset.mode).hidden = !on; });
  $("try").hidden = mode !== "check";
  history.replaceState(null, "", mode === "check" ? location.pathname : "#" + mode);
}
tabs.forEach((t, i) => {
  t.onclick = () => show(t.dataset.mode);
  t.onkeydown = (e) => { const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0; if (d) { const n = tabs[(i + d + tabs.length) % tabs.length]; n.focus(); show(n.dataset.mode); } };
});
const fromHash = () => { const m = location.hash.slice(1) || "check"; if ($("mode-" + m)) show(m); };
fromHash();
window.addEventListener("hashchange", fromHash);
window.ScamSense.show = show;

$("xform").onsubmit = (e) => { e.preventDefault(); const u = $("xurl").value.trim(); if (u) run(fetch("/api/xray", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: u }) })); else $("xurl").focus(); };
$("xsample").onclick = () => { $("xurl").value = "https://bit.ly/3Ez-Toll"; run(fetch("/api/xray/sample")); };
window.ScamSense.xray = (url) => { show("xray"); $("xurl").value = url; $("xform").requestSubmit(); };

const wait = (ms) => new Promise(r => setTimeout(r, matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : ms));

async function run(req) {
  $("xgo").disabled = true; $("xgo").textContent = "Following…";
  $("chain").replaceChildren(el("li", "hop pending", "Following the link…"));
  $("xsigns").replaceChildren(); $("landing").hidden = true;
  try {
    const r = await req;
    const x = await r.json().catch(() => ({ detail: "Our server had trouble with that link. Don't open it; try again in a minute." }));
    if (!r.ok) throw new Error(typeof x.detail === "string" ? x.detail : "We couldn't X-ray that link.");
    await draw(x);
  } catch (e) { $("chain").replaceChildren(el("li", "hop pending", e.message)); }
  finally { $("xgo").disabled = false; $("xgo").textContent = "X-ray it"; }
}

function hopCard(h, i, last) {
  const li = el("li", "hop" + (["blocked", "error", "unseen", "download"].includes(h.end) ? " stopped" : "") + (h.end === "final" ? " final" : ""));
  if (i > 0) {
    const arrow = el("div", "arrow");
    const svg = SVG("svg", { viewBox: "0 0 40 46", "aria-hidden": "true" });
    svg.append(SVG("path", { d: "M20 2 C 17 14, 23 26, 20 40 M12 31 L20 41 L28 30", class: "stroke" }));
    arrow.append(svg, el("span", null, HOW[h.how] || ""));
    li.append(arrow);
  }
  const card = el("div", "card");
  let u; try { u = new URL(h.url); } catch { u = { host: "", pathname: h.url, search: "" }; }
  const top = el("div", "hoptop");
  top.append(el("span", "step", String(i + 1)), el("b", "dom", h.host || u.host || h.url));
  const code = { blocked: "STOPPED", error: "NO ANSWER", unseen: `REFUSED ${h.status}`, download: "DOWNLOAD" }[h.end] || (h.status ? String(h.status) : "");
  if (code) top.append(el("span", "code " + (h.status >= 300 && h.status < 400 ? "moved" : h.end ? "end" : ""), code));
  card.append(top, el("div", "path", (u.pathname + u.search).slice(0, 80)));
  if (h.ip) card.append(el("div", "ip", "server " + h.ip));
  if (h.note) card.append(el("div", "why", h.note));
  for (const w of h.warnings || []) card.append(el("div", "warn", "This address " + w));
  li.append(card);
  return li;
}

async function draw(x) {
  $("chain").replaceChildren();
  if (x.sample) $("chain").append(el("li", "recorded", "Recorded example: a real-world style chain replayed through our X-ray code with a fake network."));
  for (let i = 0; i < x.hops.length; i++) {
    const li = hopCard(x.hops[i], i);
    $("chain").append(li);
    li.querySelectorAll(".stroke").forEach(p => { const L = p.getTotalLength(); p.style.strokeDasharray = L; p.style.strokeDashoffset = L; });
    await wait(i ? 520 : 200);
  }
  const [h, sub] = VERDICT[x.verdict];
  $("xsummary").textContent = h; $("xsub").textContent = sub;
  $("xsigns").replaceChildren(...x.signs.map((s, i) => { const li = el("li"); li.append(el("span", null, String(i + 1)), el("div", null, s + ".")); return li; }));
  const f = x.final;
  $("landing").hidden = !f.reached;
  if (f.reached) {
    $("ltitle").textContent = f.title ? `“${f.title}”` : "(the page has no title)";
    const rows = [
      [f.impersonates, f.impersonates ? `Pretends to be ${f.impersonates}` : "Doesn't claim to be a brand it isn't"],
      [f.password, f.password ? "Has a password box" : "No password box"],
      [f.card, f.card ? "Asks for card numbers" : "No card form"],
      [f.age_days != null && f.age_days < 90, f.age_days == null ? "Website age unknown" : f.age_days >= 730 ? `Website registered ${Math.floor(f.age_days / 365)} years ago` : `Website registered ${f.age_days} days ago`],
    ];
    $("lchecks").replaceChildren(...rows.map(([bad, t]) => el("li", bad ? "bad" : "ok", t)));
  }
}
}
