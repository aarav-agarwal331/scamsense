# Devpost submission: ScamSense (GenHacks, track: AI / Agentic Systems / Cybersecurity / Dev Tools)

> Paste into the matching Devpost fields. Fill in the [brackets] yourself.

**Name:** ScamSense
**Tagline:** Paste a weird text before you tap. ScamSense highlights the red flags, checks the links, tells you in plain words if it's a scam, and writes a warning for your family.
**Track:** AI, Agentic Systems, Cybersecurity & Dev Tools
**Built with:** python, fastapi, pydantic, javascript, html, css, claude, anthropic, ollama
**Links:** GitHub [URL] · Demo video [URL]

## Inspiration
[Make this yours, e.g. a grandparent who got a "Hi Grandma, new number" text, or a friend who lost a game account to a "free Robux" link.] Americans reported $12.5B lost to fraud in 2024, mostly starting with a text, email or call. The scripts repeat, but nobody has time to analyse a message in the moment.

## What it does
Paste any text, email or DM. ScamSense highlights the exact words that are red flags, inspects every link without opening it (look-alike domains, brand names on the wrong site, shorteners, IP addresses, punycode), and gives a plain-language verdict with safe next steps. It also writes a warning you can forward to family.

## How we built it
- **Two layers: evidence, then judgment.** A deterministic analyzer (a regex red-flag library, a URL inspector using edit distance for look-alike brands, and combo scoring) finds the red flags and their exact positions. An AI model (Claude, or a local Ollama model for privacy) weighs that evidence and returns a schema-validated verdict. This keeps highlights explainable and lets the AI overrule false alarms.
- If no model is available, a rule-based verdict takes over, so it always works, even offline.
- FastAPI backend, vanilla JS frontend, Pydantic schemas, and 6 automated tests.
- AI disclosure: we used Claude (Anthropic) as a coding assistant while building, and Claude or Ollama power the verdicts.

## Challenges we ran into
- Emoji broke our highlighting. Python counts an emoji as one character and JavaScript counts it as two, so every highlight after an emoji was off by one. We fixed it by indexing by code point on both sides.
- Avoiding false alarms: "ups" appears inside "upstream.com", so we match brand names only as whole parts of a domain.
- [Add your own.]

## Accomplishments that we're proud of
It catches `paypa1.com`, `roblox-gift.xyz` and the grandparent scam, leaves "pizza at 6?" alone, and works with no internet connection.

## What we learned
[Your own: e.g. how phishing domains are built, and why "evidence then AI" is more trustworthy than asking an AI directly.]

## What's next
- Screenshot input using OCR.
- A share-to-ScamSense button on phones.
- A browser extension for email.
- A community feed of scam scripts currently going around.
