"""Deterministic red-flag detectors. These run before (and without) any AI model, so
every highlighted phrase and link warning is reproducible and explainable."""
import ipaddress, re, unicodedata
from dataclasses import dataclass, asdict
from urllib.parse import urlsplit

BRANDS = {  # brand -> its real registrable domains
    "paypal": ["paypal.com"], "amazon": ["amazon.com"], "apple": ["apple.com", "icloud.com"],
    "netflix": ["netflix.com"], "usps": ["usps.com"], "ups": ["ups.com"], "fedex": ["fedex.com"],
    "irs": ["irs.gov"], "chase": ["chase.com"], "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"], "microsoft": ["microsoft.com", "live.com"],
    "google": ["google.com"], "coinbase": ["coinbase.com"], "venmo": ["venmo.com"],
    "zelle": ["zellepay.com"], "instagram": ["instagram.com"], "roblox": ["roblox.com"],
    "steam": ["steampowered.com", "steamcommunity.com"], "discord": ["discord.com", "discord.gg"],
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly", "ow.ly", "shorturl.at", "tiny.cc", "s.id"}
RISKY_TLDS = {"top", "xyz", "icu", "click", "live", "info", "shop", "buzz", "cyou", "rest", "mom", "sbs", "lol", "support", "online"}
TWO_PART_SUFFIXES = {"co.uk", "com.au", "co.in", "com.br", "co.jp"}

PATTERNS = [
    ("urgency", 2, r"\b(urgent|immediately|within \d+ ?(hours?|minutes?|hrs?)|act now|final notice|last chance|today only|expire[sd]?|suspend(ed)?|locked|deactivat\w+)\b",
     "Pressure to act fast so you don't stop and think"),
    ("payment", 3, r"\b(gift ?cards?|itunes card|google play card|steam card|bitcoin|crypto|usdt|wire transfer|western union|moneygram|zelle|cash ?app|venmo)\b",
     "Asks for a payment method that's hard to get back"),
    ("secrets", 3, r"\b(verification code|one[- ]time (pass)?code|otp|pin|password|social security|ssn|login details|security code|2fa code)\b",
     "Asks for a code, password or personal number"),
    ("prize", 2, r"\b(you('ve| have)? won|winner|claim your (prize|reward)|free (iphone|gift|money)|lottery|sweepstakes|selected)\b",
     "Prize or reward you didn't enter for"),
    ("impersonation", 1, r"\b(irs|social security administration|police|sheriff|usps|fedex|ups|amazon|paypal|apple support|microsoft support|bank|tech support|customer service)\b",
     "Claims to be an official organisation or company"),
    ("family", 2, r"\b(hi (mom|dad|grandma|grandpa)|new (phone|number)|it'?s me|don'?t tell (mom|dad|anyone)|i'?m in (trouble|jail)|bail)\b",
     "Classic 'family member in trouble' / new-number script"),
    ("secrecy", 2, r"\b(keep (this|it) (a )?secret|don'?t tell|confidential|do not share this)\b",
     "Asks you to keep it secret"),
    ("delivery", 1, r"\b(package|parcel|delivery|shipment)\b.{0,40}\b(failed|held|on hold|unable|redeliver|address)\b",
     "Failed-delivery story, a very common text scam"),
    ("job", 2, r"\b(work from home|earn \$?\d+.{0,12}(per|a) (day|hour)|easy money|part[- ]time job|recruit(ing|er))\b",
     "Too-good-to-be-true job offer"),
]


@dataclass
class Finding:
    kind: str
    weight: int
    why: str
    start: int = -1
    end: int = -1
    text: str = ""


def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


URL_RE = re.compile(r"\b((?:https?://|www\.)[^\s<>\"']+|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|gov|top|xyz|icu|click|live|info|shop|buzz|ly|gg|co|io|me|support|online|sbs|lol|cyou|rest|mom)(?:/[^\s<>\"']*)?)", re.I)


def inspect_url(raw: str) -> list[str]:
    """Return human-readable warnings for one link."""
    url = raw if re.match(r"https?://", raw, re.I) else "http://" + raw
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    warns = []
    if not host:
        return warns
    if host.startswith("xn--") or ".xn--" in host or any(ord(c) > 127 for c in host):
        warns.append("uses look-alike international letters (punycode)")
    try:
        ipaddress.ip_address(host)
        warns.append("goes to a bare IP address instead of a company website")
        return warns
    except ValueError:
        pass
    reg = _registrable(host)
    name = reg.split(".")[0]
    tld = reg.rsplit(".", 1)[-1]
    if reg in SHORTENERS:
        warns.append("is a link shortener that hides where it really goes")
    if tld in RISKY_TLDS:
        warns.append(f"ends in .{tld}, a domain ending scammers use a lot")
    if "@" in raw:
        warns.append("contains '@', which can hide the real destination")
    tokens = set(re.split(r"[.\-]", host))
    squashed = re.sub(r"[^a-z]", "", host)
    official = any(reg in real for real in BRANDS.values())
    for brand, real in BRANDS.items():
        if official:
            break
        if brand in tokens or (len(brand) >= 5 and brand in squashed):
            warns.append(f"mentions '{brand}' but isn't {real[0]}")
            break
        if len(brand) >= 5 and 0 < _lev(name, brand) <= 2:
            warns.append(f"looks like a misspelling of {real[0]}")
            break
    if parts.scheme == "http" and raw.lower().startswith("http://"):
        warns.append("isn't secure (http, not https)")
    if host.count(".") >= 4 or len(host) > 45:
        warns.append("has an unusually long, complicated address")
    return warns


def analyze(text: str) -> dict:
    # Offsets must index the original text (the UI highlights by them), so only
    # normalise when it doesn't change the length.
    nf = unicodedata.normalize("NFKC", text)
    norm = nf if len(nf) == len(text) else text
    findings: list[Finding] = []
    for kind, weight, pat, why in PATTERNS:
        for m in re.finditer(pat, norm, re.I):
            findings.append(Finding(kind, weight, why, m.start(), m.end(), m.group(0)))
    links = []
    for m in URL_RE.finditer(norm):
        raw = m.group(0).rstrip(".,);!?")
        w = inspect_url(raw)
        links.append({"url": raw, "warnings": w})
        if w:
            findings.append(Finding("link", 3 + min(len(w), 3), "Suspicious link: it " + "; it ".join(w),
                                    m.start(), m.start() + len(raw), raw))
    kinds = {f.kind for f in findings}
    score = sum(max(f.weight for f in findings if f.kind == k) for k in kinds)
    # combinations that are much stronger together than apart
    if {"impersonation", "link"} <= kinds or {"urgency", "payment"} <= kinds or {"family", "payment"} <= kinds:
        score += 3
    level = "high" if score >= 8 else "medium" if score >= 4 else "low"
    return {"score": score, "level": level, "findings": [asdict(f) for f in findings], "links": links}
