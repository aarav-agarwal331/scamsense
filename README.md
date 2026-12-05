# 🛡️ ScamSense

**Paste a weird text, email or DM. ScamSense tells you in plain words whether it's a scam, what gave it away, and what to do instead. Then it writes a warning you can send to your family.**

Built for GenHacks, in the *AI, Agentic Systems, Cybersecurity & Dev Tools* track.

## The problem
Americans reported $12.5 billion lost to fraud in 2024 (FTC), and most of it started with a text, email or call. Older adults lose the most when they are scammed, and teens get hit by gaming scams like "free Robux". Most scams follow the same few scripts, but you have to spot them in the 10 seconds before you tap.

## What it does
- **Highlights the exact words** that are red flags: pressure tactics, gift-card or crypto payment requests, requests for codes or passwords, "Hi Grandma, new number" scripts, fake prizes, and failed-delivery stories.
- **Inspects every link** without opening it. It catches look-alike domains (`paypa1.com`), brand names on the wrong domain (`roblox-gift.xyz`), link shorteners, bare IP addresses, punycode lookalikes, risky domain endings and insecure http.
- **Gives a verdict in plain language** (scam / be careful / looks okay), with 2–4 safe next steps. It never tells you to use a link or number from the message itself.
- **Writes a warning for your family**, ready to copy and forward.

## How it works
```
message ──► analyzers.py (deterministic)                         ──► highlighted red flags + link warnings
                │  regex red-flag library · URL inspector · combo scoring
                ▼
        AI judge (Claude / local Ollama) ◄── message + evidence ──► structured Verdict JSON (Pydantic)
                │  (no model available? → rule-based verdict, so it always works)
                ▼
          FastAPI ──► web UI
```
- **Evidence first, then AI.** Fixed rules find the red flags and their exact positions, so every highlight can be reproduced and explained. The AI weighs that evidence the way a person would. It can overrule over-eager rules, so a real bank alert that says "urgent" isn't flagged, and it writes the explanation and advice.
- **Structured output.** The model must return JSON that matches a schema, so the UI never shows broken text.
- **Works without AI or the internet.** If no model is available, a rule-based verdict takes over. With Ollama, messages never leave your computer, which matters when people paste private texts.

## Run it
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
ollama pull llama3.1:8b        # optional: local AI (or: ant auth login / ANTHROPIC_API_KEY for Claude)
uvicorn app.main:app --reload  # open http://localhost:8000
```
Force a mode with `SCAMSENSE_PROVIDER=claude|ollama|rules`. Run the tests with `pytest -q`.

## Built with
Python, FastAPI, Pydantic, vanilla JS/CSS, Anthropic Claude API, Ollama.
AI disclosure: we used Claude (Anthropic) as a coding assistant, and Claude or Ollama models power the verdicts. The team reviewed and tested every part and can explain all of it.

## License
MIT
