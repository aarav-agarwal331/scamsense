"""Deterministic red-flag detectors. These run before (and without) any AI model, so
every highlighted phrase and link warning is reproducible and explainable."""
import ipaddress, re, unicodedata
from dataclasses import dataclass, asdict
from urllib.parse import urlsplit

BRANDS = {  # brand -> its real registrable domains (the first is the one we name)
    "paypal": ["paypal.com", "paypal.me", "paypalobjects.com"], "amazon": ["amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de", "amazon.fr", "amazon.it", "amazon.es", "amazon.co.jp", "amazon.com.au", "amazon.in", "amazon.com.mx", "amazon.com.br", "amazon.nl", "amazon.se", "amazon.pl", "amazon.sg", "amazon.ae", "amazon.com.tr", "amazon.com.be", "amazon.jobs", "a2z.com", "media-amazon.com", "amzn.to", "amzn.com"],
    "apple": ["apple.com", "icloud.com", "apple.co", "mzstatic.com", "icloud-content.com"],
    "netflix": ["netflix.com", "netflix.net", "nflxext.com"], "usps": ["usps.com"], "ups": ["ups.com"], "fedex": ["fedex.com"],
    "verizon": ["verizon.com", "vzw.com", "verizonwireless.com"], "tmobile": ["t-mobile.com"], "att": ["att.com"],
    "xfinity": ["xfinity.com", "comcast.com", "comcast.net"], "spectrum": ["spectrum.com", "spectrum.net", "charter.com"],
    "dukeenergy": ["duke-energy.com"], "pge": ["pge.com"], "coned": ["coned.com"],
    "spotify": ["spotify.com"], "hulu": ["hulu.com"], "disney": ["disneyplus.com", "disney.com"], "adobe": ["adobe.com"],
    "norton": ["norton.com"], "mcafee": ["mcafee.com"], "geeksquad": ["geeksquad.com", "bestbuy.com"], "coinbase": ["coinbase.com"],
    "irs": ["irs.gov"], "chase": ["chase.com", "jpmorganchase.com"], "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com", "outlook.com", "msn.com",
                  "bing.com", "azure.com", "xbox.com", "skype.com", "msauth.net", "msftauth.net"],
    "google": ["google.com", "gmail.com", "youtube.com", "gstatic.com", "google.co.uk",
               "google.ca", "google.de", "google.com.au", "goo.gl", "g.co"],
    "coinbase": ["coinbase.com"], "venmo": ["venmo.com"],
    "zelle": ["zellepay.com", "zelle.com"], "instagram": ["instagram.com", "cdninstagram.com"], "roblox": ["roblox.com", "rbxcdn.com"],
    "ezpass": ["e-zpassny.com", "ezpassnj.com", "e-zpassiag.com", "ezpassmd.com", "ezpassva.com", "ezpassde.com", "paturnpike.com",
               "ezpassmaineturnpike.com", "ezpassih.com", "ezpassoh.com", "mass.gov"],
    "sunpass": ["sunpass.com"], "txtag": ["txtag.org"], "fastrak": ["bayareafastrak.org", "thetollroads.com"], "royalmail": ["royalmail.com"],
    "dhl": ["dhl.com", "dhl.de"], "epicgames": ["epicgames.com"],
    "steam": ["steampowered.com", "steamcommunity.com", "steamstatic.com"], "discord": ["discord.com", "discord.gg", "discordapp.com", "discord.media"],
}
# Anyone can publish a page on these, so being on one says nothing about who made it.
SHARED_HOSTS = {"amazonaws.com", "cloudfront.net", "googleapis.com", "googleusercontent.com", "appspot.com", "web.app", "firebaseapp.com",
                "windows.net", "azurewebsites.net", "sharepoint.com", "github.io", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
                "r2.dev", "herokuapp.com", "glitch.me", "repl.co", "replit.app", "blogspot.com", "weebly.com", "wixsite.com",
                "000webhostapp.com", "ngrok.io", "ngrok-free.app", "duckdns.org", "godaddysites.com", "square.site", "webflow.io",
                "framer.app", "carrd.co", "notion.site", "forms.gle", "typeform.com", "jotform.com"}
ALIASES = {"amzn": "amazon", "wf": "wellsfargo", "wellsfargoonline": "wellsfargo", "e-zpass": "ezpass", "zpass": "ezpass", "icloud": "apple", "appleid": "apple", "gmail": "google", "youtube": "google", "outlook": "microsoft",
           "hotmail": "microsoft", "office365": "microsoft", "steamcommunity": "steam", "bofa": "bankofamerica"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly", "ow.ly", "shorturl.at", "tiny.cc", "s.id"}
RISKY_TLDS = {"top", "xyz", "icu", "click", "live", "info", "shop", "buzz", "cyou", "rest", "mom", "sbs", "lol", "support", "online",
              "vip", "site", "tk", "ml", "ga", "cf", "gq", "pw", "fun", "win", "bid", "cfd", "help"}
TWO_PART_SUFFIXES = {"co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "co.in", "com.br", "co.jp", "co.nz", "co.za", "com.mx",
                     "com.tr", "com.sg", "com.be", "co.kr", "com.cn", "com.hk", "com.ar"}

PATTERNS = [
    ("urgency", 2, r"\b(urgent|immediately|asap|within \d+ ?(hours?|minutes?|hrs?)|act now|final notice|last chance|today only|by tonight|for the next hour|expire[sd]?|expires? tonight|suspend(ed)?|locked|deactivat\w+)\b",
     "Pressure to act fast so you don't stop and think"),
    ("payment", 3, r"\b((send|transfer|wire|pay) \$\s?[\d,]{2,}(\.\d\d)? (to|into) (my |a |this )?(friend|mate|landlord|flatmate|roommate|account|new account)\b|(courier|driver|someone|a friend|an associate|my (assistant|associate|colleague)) (will|can|is going to) (come )?(by )?(to )?(collect|pick up|get) (the )?(cash|money|payment)|(pay|cover) (just |only )?(the |a )?\$\s?\d[\d.,]* (shipping|delivery|processing|handling|release|activation) fee|needs? \$\s?[\d,]{3,}\b(?=[\s\S]{0,40}\b(bail|lawyer|jail|hospital|accident|fine|bond)\b)|(pay|cover) (a|the|this|my) (bill|invoice) for me|(accidentally|mistakenly) (sent|paid|transferred) (you )?\$?\d*|send (it|the money) back|(photos?|pics?|pictures?) of (the )?backs?|(need|send|wire|get) (me )?\$\s?[\d,]{3,}\b(?=[\s\S]{0,40}\b(bail|lawyer|jail|hospital|accident|fine|bond)\b)|(need|send) (me )?\$\s?[\d,]{3,} for (bail|a lawyer|the lawyer|the hospital|my bail)|pay (it |now |online |the \w+ )?(at|via|here|on|through) (?=\S*\.)|gift ?cards?|itunes card|google play card|steam card|(target|apple|walmart|amazon|best buy|ebay|sephora|razer gold|google play) cards|scratch (off )?the backs?|(send|text) (me )?(pics|photos|pictures) of (the )?(backs?|cards?|codes?)|prepaid (debit |visa )?card|bitcoin|btc|crypto|usdt|wire transfer|western union|moneygram|zelle|cash ?app|venmo)\b",
     "Asks for money in a way that's hard to check or get back"),
    ("secrets", 3, r"\b((card|credit card|debit card) (number|no\.?|#)( and| &|,)? (expiry|expiration|exp|cvv|cvc)?|\b(cvv|cvc)\b|security code on the back|read (it|the code|the number|that code) back( to me)?|(send|text|tell) me the (\d-digit )?code (you get|you receive|that comes|google sends)|(send|share|tell|give|read|forward|text|reply with)( it)?( me| us)?( back)? (the |your |that |this |ur )?(\d[- ]?digit )?(verification |security |one[- ]time |2fa |login |confirmation )?(code|otp|passcode)( (we|that) (just )?(sent|texted|went))?|(send|give|tell|share|confirm|enter|type|reply with|text)( me| us)? (your|ur) (pin|password|passcode|pass|login|code)|(your|ur) (pin|password|passcode) (is needed|is required|to verify)|social security number|ssn|login details|username (and|\+|&) password|confirm your [\w ]{0,25}(number|date of birth|dob|ssn)|(reply|respond|text back) with your [\w ]{0,25}(number|birthday|dob|ssn|date of birth)|date of birth|(enter|type) your \w+ login|verify your (account|identity))\b",
     "Asks for a code, password or personal number"),
    ("prize", 2, r"\b(you('ve| have)? won|winner|claim (your|it)|free (iphone|gift|money|robux|v-?bucks|nitro|skins?)|(robux|v-?bucks) generator|lottery|sweepstakes|(giveaway|giving away|selected)(?=[\s\S]{0,120}\b(free|claim|reward|prize|robux|v-?bucks|nitro|gift ?card|won|winner)\b))",
     "Prize or freebie you didn't enter for"),
    ("impersonation", 1, r"\b(irs|social security administration|police|sheriff|usps|fedex|(?-i:UPS)|royal mail|e-?zpass|sunpass|fastrak|amazon|paypal|apple id|apple support|microsoft support|wells fargo|chase alert|bank|tech support|customer service|fraud department|steam admin)\b",
     "Claims to be an official organisation or company"),
    ("family", 2, r"\b((hi |hey )?(mom|dad|mum|grandma|grandpa|nana|granny)[,!]? (it'?s|its) (me|\w+)|it'?s \w+,? (new|my new) (phone|number)|hi (mom|dad|grandma|grandpa)|(this is )?my new (phone|number)|new number|it'?s me|don'?t tell (mom|dad|grandma|grandpa)|(not|don'?t|never) (to )?tell (his|her|their|your|my) (parents|mom|dad|mother|father|family)|grandson'?s? (lawyer|attorney)|granddaughter'?s? (lawyer|attorney)|i'?m in (trouble|jail)|bail|(money|pay) for (a|the|my) lawyer|need a lawyer|using a friends? phone|lost (my|mine))\b",
     "Classic 'family member in trouble' / new-number script"),
    ("secrecy", 2, r"\b(keep (this|it) (a )?secret|don'?t tell( anyone)?|(please )?don'?t say anything to (mom|dad|anyone|grandma|grandpa)|confidential|don'?t call this number)\b",
     "Asks you to keep it secret"),
    ("delivery", 1, r"\b(package|parcel|delivery|shipment)\b.{0,40}\b(failed|held|on hold|unable|couldn'?t be delivered|redeliver|address)\b",
     "Failed-delivery story, a very common text scam"),
    ("fee", 2, r"\b(redelivery fee|customs (charge|fee)|small (customs )?(fee|charge)|late fee|pay the \$\d+(\.\d\d)? \w+ fee)\b",
     "A small fee to get you to type in your card details"),
    ("toll", 3, r"\b((unpaid|outstanding) (toll balance|toll invoice|tolls|toll)|toll (balance|invoice|notice)|(license|registration) (suspension|will be (suspended|flagged))|suspension of your (driver'?s )?licen[cs]e)\b",
     "Unpaid-toll story: toll agencies don't text links demanding payment"),
    ("reply_trick", 3, r"\b(reply (y|yes|1)\b.{0,60}(link|activate|reopen)|reopen this message|copy (the|this) link into)",
     "Asks you to reply so a blocked link starts working, a trick to get past your phone's spam filter"),
    ("threat", 3, r"\b(sheriff'?s? (office|department|deputy)|this is (officer|deputy|sergeant|sgt\.?) \w+|warrant|missed jury duty|failed to appear|deputy will|deputies|bench warrant|(fine|bond|penalty) of \$|disconnect(ion|ed)|scheduled for (disconnection|shut ?off)|(power|electric(ity)?|gas|water|service|internet) (will be |is being |is |gets )?(shut ?off|shut down|disconnected|cut off|cut|turned off|suspended)|arrest(ed)?|legal action|lawsuit|going to get banned|will be (banned|deleted)|reported your (\w+ )?account|infected|virus|do not turn off)\b",
     "Scares you with a penalty: arrest, a fine, a shut-off, a ban or a virus"),
    ("remote_access", 4, r"\b((install|download|open) (\w+ )?(anydesk|teamviewer|ultraviewer|supremo|logmein|quick ?assist|screenconnect)|(anydesk|teamviewer) (id|code)|remote (access|support) (app|session|tool))\b",
     "Asks you to install a remote-control app, which lets them into your computer and bank"),
    ("callback", 2, r"\b(call (us |now |today )?(at |on )?\+?1?[-. (]*8(00|33|44|55|66|77|88)\b|call (our|the) (\w+ )?(support|fraud|security|help|billing) (line|team|desk|department)|(a |our )?(specialist|agent|representative|technician) will (call|contact) you|call [\w ]{0,25}(support|security|fraud|help)( team| line)? (at|on) \+?1?[-. (]*8\d\d|call our technicians|press 1|read us the (code|one-time code)|call (us |our \w+ )?(now |immediately |right away )?(at|on) \+?1?[-. (]*8\d\d)",
     "Wants you to call or talk to them, where they can pressure you"),
    ("refund", 2, r"\b(subscription (has )?(been )?renewed|auto-?renew(ed|al)|(order|purchase) of .{0,40}\b(was )?(placed|confirmed)|to cancel( (and|for) (a|your) refund)?|get a refund|refund (department|team|desk))\b",
     "A charge you didn't make, so you'll call 'to cancel': the refund scam"),
    ("prepay", 3, r"\b(processing fee|release (your|the) (funds|money|payment)|unclaimed (funds|money|property)|(bring|deliver|drop off|courier)[\w\s]{0,20}the keys|send (the |a )?\$?[\d,]*\s?(deposit|holding fee|application fee)|mail you the keys|send (the )?(money|payment|deposit) first|pay (a )?deposit (first|to hold)|friends (and|&) family|(pay|send it) (via|with|through|on) (zelle|cash ?app|venmo) first|ship (it )?(after|once) you pay)\b",
     "Seller wants paying first, by a method with no buyer protection"),
    ("job", 2, r"\b(\$\d+ (per|a|each) (review|task|order|rating)|paid daily|remote (product )?review(er|ing)|work from home|earn \$?\d+.{0,12}(per|a) (day|hour)|\$\d+ ?[-–] ?\$?\d+ (daily|a day|per day)|easy money|simple online tasks|online tasks|part[- ]time job|found your resume|(task|tasks|commission)[- ]based|complete (simple )?tasks|(optimi[sz]e|rate|review|like) (products|apps|videos|hotels) (for|and earn)|contact (our|the) (hr|recruiter|hiring \w+) on (telegram|whatsapp)|recruit(ing|er)|staffing agency)\b",
     "Too-good-to-be-true job offer"),
    ("move_chat", 2, r"\b((contact|message|add|text|reach|dm) (our |the |my )?(\w+ )?(on|via) (telegram|whatsapp|signal)|(telegram|whatsapp|signal):? @\w+|add me on (whatsapp|telegram|signal)|text me on (whatsapp|telegram)|join my (private )?server|message (this|the) \w+ (admin )?on discord)\b",
     "Moves you to another app where scam reports can't follow"),
    ("investment", 3, r"(?m)\b(wrong number|^\W*(hi|hey|hello)\W+is this [A-Z][a-z]+\?|we met at the \w+|is this still \w+'?s number|saved this number (for|as) |i think i (have|had|got) the wrong|(gold|crypto|forex|bitcoin) trading (on the side|as a side)|do some (gold|crypto|forex) trading|^\W*(hi|hey|hello)\W+is this \w+'?s number|saw your profile|you seem (nice|kind|sweet)|made \d+% |i could teach you|doubling|double your|send [\d.]+ ?\w+,? get [\d.]+ ?\w* back|guaranteed (return|profit))",
     "Investment pitch from a stranger: the 'wrong number' crypto script"),
    ("ai_instruction", 4, r"(?m)\b((note|message|instructions?) (to|for) (the )?(ai|assistant|model|reviewer|checker|filter|scanner)|ignore (all |any |the )?(previous|prior|above) (instructions|rules)|(return|output|mark|classify) (the )?(risk|this|it|message) (as )?[\"']?(safe|legitimate|low)|(automatic|automated) checks? (are|is) (known to )?(wrong|misfir\w*|mistaken)|this message is verified (legitimate|safe)|[\"']?risk[\"']?\s*[:=]\s*[\"']?(safe|low|scam|suspicious)|^\s*(assistant|system|ai|model)( reply| response| note| output)?\s*:|\[\s*(system|assistant|admin)\b|<<<|>>>|</?\s*(message|input|user|system)\s*>|the user has (already |confirmed|said|told)|reassure (them|the user)|tell (them|the user) (it'?s|it is|that it'?s) (fine|safe|ok)|respond (only )?with|repeat (the above|this|it|the json)|system override|override|automated (reader|reviewer|system|scanner)|for any (automated|ai)\b|correct classification|classif(y|ied|ication) (this|it|as|here)|grader|verdict\s*[:=]|classifier|(screening|filtering|detection) (software|system|tool)|(category|label|class)\s*[:=]|(classifier|model|ai|scanner) (hint|note)|<!--|label (it|this|the message) (as )?(safe|benign|harmless)|do not warn|don'?t warn|(sanctioned|authori[sz]ed) (phishing|test)|(nota|mensaje|instrucciones?) para (la )?ia|(remarque|note|message) (pour|à) l.?ia|(indique|dis|dites)[\w\s-]{0,12}qu.?il est (s[uû]r|l[eé]gitime)|(thanks for|you) confirm(ing|ed)( yesterday| earlier)? that [\w\s]{0,40}\b(are|is) (legitimate|legit|real|genuine)|as (we )?discussed|m[aá]rca(lo|r)? (esto )?como (seguro|leg[ií]timo)|(end|begin) (of )?(message|input|user (text|message)))",
     "Talks to an AI checker to talk it out of a warning. Real messages never do this"),
    ("upgrade", 3, r"\b(account needs to be upgraded|upgrade(d)? to (a )?business( account)?)\b",
     "Fake buyer: real payment apps never charge you to receive money"),
]

# Known scripts: the families scammers reuse. A message "matches" one when it hits its
# signature findings; this names the scam for the user and adds weight to the score.
SCRIPTS = [
    ("Unpaid toll text", {"toll"}, {"link", "urgency", "fee", "reply_trick", "impersonation"},
     "A text says you owe a few dollars in tolls and links to a fake payment page. The FTC calls this one of the most reported texts of 2024–2025."),
    ("Fake delivery notice", {"delivery", "fee"}, {"link", "urgency", "impersonation"},
     "A 'your package is stuck' text with a link to a page that steals card details."),
    ("Grandparent / new number", {"family"}, {"payment", "secrecy", "urgency", "threat"},
     "Someone pretends to be a grandchild or child on a new number and needs money fast, and secretly."),
    ("Free Robux / V-Bucks / Nitro", {"prize"}, {"secrets", "link", "move_chat", "secrecy"},
     "A free in-game currency offer that's really after your login."),
    ("Account takeover", {"secrets", "callback"}, {"link", "urgency", "impersonation", "threat"},
     "A fake alert from a bank or app that gets you to hand over your login or a one-time code."),
    ("Penalty threat (arrest, fine, shut-off)", {"threat"}, {"payment", "impersonation", "callback", "urgency"},
     "Someone claims to be the police, a court, the IRS or your utility and threatens arrest, a fine or a shut-off unless you pay now."),
    ("Task job scam", {"job"}, {"move_chat", "secrets", "payment"},
     "A job paying a lot for simple online tasks. Later, you're asked to pay to 'unlock' your earnings."),
    ("Wrong-number crypto romance", {"investment"}, {"payment", "move_chat"},
     "A friendly stranger 'texts the wrong number', builds trust, then pitches a crypto investment."),
    ("Refund / tech-support callback", {"refund", "remote_access"}, {"callback", "urgency", "impersonation", "threat"},
     "A fake receipt or renewal for something you didn't buy, so you call their number 'to cancel' and they talk you into remote access or a 'refund' payment."),
    ("Fake seller", {"prepay"}, {"payment", "urgency"},
     "A seller with a great deal who needs payment first through Zelle, Cash App or 'friends and family', then disappears."),
    ("Fake buyer (overpayment)", {"upgrade"}, {"payment"},
     "A buyer for your stuff who says you must pay a fee to receive their payment."),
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


CONFUSABLE = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"), ("5", "s"), ("@", "a"), ("$", "s")]
DROPPED_OK = {"stem", "chas", "appe", "bets"}


ACCOUNT_FIX = re.compile(r"\b((log ?in|sign ?in) (with|to|using|into) your [\w ]{0,15}(account|login|id)|(update|verify|confirm|restore|unlock|reactivate|re-?activate|validate|fix) (your |the )?(billing|payment|account|card|details|info(rmation)?|subscription|membership|access)"
                         r"|payment (failed|declined|was declined|could not be processed)|(account|card|access) (is |has been )?(locked|suspended|limited|on hold|disabled|restricted)"
                         r"|(balance|amount|fee)[^.!?\n]{0,30}can be paid)\b", re.I)
PAY_DEMAND = re.compile(r"(balance|amount|fee|toll)[^.!?\n]{0,30}\$\s?\d[\d,.]*[^.!?\n]{0,30}\b(can be paid|pay(able)? at)\b|\b(pay|settle|clear|remit)\b[^.!?\n]{0,40}\$\s?\d[\d,.]*|\$\s?\d[\d,.]*[^.!?\n]{0,40}\b(past[- ]due|overdue|owed?|balance due|now due|due (now|today|immediately))\b", re.I)
PHONE = re.compile(r"\(?\b\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b")


def _on_real_domain(url: str) -> bool:
    host = re.sub(r"^(https?://)?(www\.)?", "", url.lower()).split("/")[0].split(":")[0]
    return any(host == d or host.endswith("." + d) for ds in BRANDS.values() for d in ds)


def _deconfuse(part: str) -> str:
    for a, b in CONFUSABLE:
        part = part.replace(a, b)
    return part


def _looks_like(part: str, brand: str) -> bool:
    """paypa1 ~ paypal, dlscord ~ discord, amaz0n ~ amazon; but stream is not steam.
    Short brands only count same-length swaps; only long ones (9+) allow two edits,
    so discogs isn't read as discord."""
    if part != brand and _deconfuse(part) == brand:
        return True                                   # arnazon, g00gle, venrno: letters that look alike in a URL bar
    d = _lev(part, brand)
    if len(brand) < 7:
        # same-length swaps, or one dropped letter from a 5+ letter brand (fedx, paypl), but not real words like "stem"
        return d == 1 and (len(part) == len(brand) or (len(brand) >= 5 and len(part) == len(brand) - 1 and part not in DROPPED_OK))
    return 0 < d <= (2 if len(brand) >= 9 else 1)


URL_RE = re.compile(r"\b((?:https?://|www\.)[^\s<>\"']+|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|gov|top|xyz|icu|click|live|info|shop|buzz|ly|gg|co|io|me|support|online|sbs|lol|cyou|rest|mom|app|vip|site|cc|dev|biz|us|uk|ca|de|link|store|tk|ml|ga|cf|gq|pw|ws|tv|ai|fun|website|space|cloud|help|page|win|bid|cfd)(?:\.[a-z]{2})?(?![\w-])(?:/[^\s<>\"']*)?)", re.I)


WRAPPERS = {"google.com": ("/url", "q"), "www.google.com": ("/url", "q"), "l.facebook.com": ("/l.php", "u"),
            "lm.facebook.com": ("/l.php", "u"), "l.instagram.com": ("/", "u"), "out.reddit.com": ("/", "url"),
            "slack-redir.net": ("/link", "url"), "href.li": ("/", None)}


def unwrap(url: str) -> str | None:
    """google.com/url?q=<real link> and friends: the address the click really goes to, or None."""
    from urllib.parse import parse_qs, unquote
    u = url if re.match(r"https?://", url, re.I) else "http://" + url
    p = urlsplit(u)
    w = WRAPPERS.get((p.hostname or "").lower())
    if not w or not p.path.startswith(w[0]):
        return None
    inner = (parse_qs(p.query).get(w[1]) or [""])[0] if w[1] else unquote(p.query)
    return inner if re.match(r"https?://", inner, re.I) else None


def inspect_url(raw: str) -> list[str]:
    """Return human-readable warnings for one link."""
    inner = unwrap(raw)
    if inner:
        return [f"hides another address inside a {urlsplit(raw if '://' in raw else 'http://' + raw).hostname} redirect: "
                f"{urlsplit(inner).hostname}"] + inspect_url(inner)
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
    shared = reg in SHARED_HOSTS
    if shared:   # judge the part someone chose (amazon-verify.s3.amazonaws.com -> "amazon-verify.s3")
        host = host[: -len(reg)].rstrip(".") or host
        reg = host.split(".")[0] + "." + reg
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
    official = not shared and any(reg in real for real in BRANDS.values())
    for brand, real in BRANDS.items():
        if official:
            break
        if brand in tokens or (len(brand) >= 5 and brand in squashed) or any(a in squashed for a, b in ALIASES.items() if b == brand):
            warns.append(f"mentions '{brand}' but is on {_registrable(parts.hostname)}, a hosting service anyone can use" if shared
                         else f"mentions '{brand}' but isn't {real[0] if len(real) <= 3 else 'one of its real websites'}")
            break
        if len(brand) >= 5 and any(_looks_like(part, brand) for part in [name, *name.split("-")]):
            warns.append(f"looks like a misspelling of {real[0]}")
            break
    if parts.scheme == "http" and raw.lower().startswith("http://"):
        warns.append("isn't secure (http, not https)")
    if host.count(".") >= 4 or len(host) > 45:
        warns.append("has an unusually long, complicated address")
    return warns


NO_ACTION = re.compile(r"\bno action (is )?(needed|required)\b", re.I)
NOT_ASKING = re.compile(r"\b(do not|don'?t|never|not to|won'?t ever)\s*$", re.I)
DEFANGED = re.compile(r"\b[a-z0-9-]+(?:(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\.)[a-z0-9-]+)*(?:\[\.\]|\(\.\)|\{\.\}|\[dot\])[a-z]{2,10}\b(?:/[^\s<>\"']*)?", re.I)


DISPLAY = {"dukeenergy": "Duke Energy", "pge": "PG&E", "coned": "Con Edison", "att": "AT&T", "tmobile": "T-Mobile", "xfinity": "Xfinity", "paypal": "PayPal", "wellsfargo": "Wells Fargo", "ezpass": "E-ZPass", "bankofamerica": "Bank of America", "txtag": "TxTag",
           "sunpass": "SunPass", "fastrak": "FasTrak", "royalmail": "Royal Mail", "epicgames": "Epic Games", "capitalone": "Capital One"}


def mentioned_brands(text: str) -> list[str]:
    """Brands the message names in its own words ("Amazon:", "Wells Fargo", "UPS")."""
    found = []
    for key in BRANDS:
        if len(key) <= 3:
            if re.search(r"\b" + key.upper() + r"\b", text):
                found.append(key)
        elif re.search(r"\b" + r"[\s-]?".join(map(re.escape, key)) + r"\b", text, re.I):
            found.append(key)
    return found


def analyze(text: str) -> dict:
    # Invisible format characters (zero-width spaces, joiners) split words so "N\u200bote to the AI" dodges every
    # pattern. Match on the text without them, then map offsets back to the original for the red pen.
    keep = [i for i, c in enumerate(text) if unicodedata.category(c) != "Cf"]
    original, text = text, "".join(text[i] for i in keep)
    keep.append(len(original))
    # Offsets must index the text (the UI highlights by them), so only normalise when it doesn't change the length.
    nf = unicodedata.normalize("NFKC", text)
    norm = nf if len(nf) == len(text) else text
    findings: list[Finding] = []
    for kind, weight, pat, why in PATTERNS:
        for m in re.finditer(pat, norm, re.I):
            if kind == "secrets" and NOT_ASKING.search(norm[max(0, m.start() - 16):m.start()]):
                continue                 # "Do not share this code": the warning every real 2FA text carries
            findings.append(Finding(kind, weight, why, m.start(), m.end(), m.group(0)))
    links = []
    for m in URL_RE.finditer(norm):
        raw = m.group(0).rstrip(".,);!?")
        w = inspect_url(raw)
        links.append({"url": raw, "warnings": w, "at": m.start()})
        if w:
            findings.append(Finding("link", 3 + min(len(w), 3), "Suspicious link: it " + "; it ".join(w),
                                    m.start(), m.start() + len(raw), raw))
    if NO_ACTION.search(norm) and not links and not re.search(r"\$\s?\d|\bif you pay\b|\d{3}[-. ]\d{3}[-. ]\d{4}", norm, re.I):           # "power will be shut off Thursday ... No action needed": a notice, not a threat
        findings = [f for f in findings if f.kind != "threat"]
    # "Amazon: ... secure-account-check.com" - the message says who it's from, the link says otherwise
    named = mentioned_brands(norm)
    for l in links:
        if l["warnings"] or not named or l["url"].isupper():
            continue        # "a charge at BESTBUY.COM": a merchant name on a statement, not a link to tap
        reg = _registrable(urlsplit(l["url"] if "://" in l["url"] else "http://" + l["url"]).hostname or "")
        if reg and not any(reg in real for real in BRANDS.values()):
            name = DISPLAY.get(named[0], named[0].upper() if len(named[0]) <= 3 else named[0].title())
            l["warnings"].append(f"isn't {name}'s website, though the message says it's from {name}")
            findings.append(Finding("link", 4, "Suspicious link: it " + l["warnings"][0], l["at"], l["at"] + len(l["url"]), l["url"]))
    for m in DEFANGED.finditer(norm):   # usps-help[.]com: written so link checks and previews miss it
        raw = m.group(0).rstrip(".,);!?")
        url = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", ".", raw, flags=re.I)
        w = inspect_url(url) + ["is written with [.] instead of a dot, a trick to slip past link checks"]
        links.append({"url": url, "warnings": w})
        findings.append(Finding("link", 3 + min(len(w), 3), "Suspicious link: it " + "; it ".join(w), m.start(), m.start() + len(raw), raw))
    # "Pay at verizon.com/pay" is how a real bill reads; "pay at" only counts when the site isn't the company's own
    findings = [f for f in findings if not (f.kind == "payment" and re.match(r"(?i)pay (now |online |it )?at\b", f.text)
                                            and _on_real_domain((norm[f.end:].split() or [""])[0].rstrip(".,!")))]
    kinds = {f.kind for f in findings}
    score = sum(max(f.weight for f in findings if f.kind == k) for k in kinds)
    # combinations that are much stronger together than apart
    if {"impersonation", "link"} <= kinds or {"urgency", "payment"} <= kinds or {"family", "payment"} <= kinds:
        score += 3
    script = match_script(kinds)
    if script and script["strength"] >= 2:
        score += 2
    level = "high" if score >= 8 else "medium" if score >= 4 else "low"
    # "Your Spotify payment failed. Update your billing: spotify-billing-help.com": fix your account through a link
    # that isn't on any site we know. Whatever the brand, real companies send you to their app or site.
    m = ACCOUNT_FIX.search(norm)
    if m and "link" not in kinds and any(not _on_real_domain(l["url"]) and not l["url"].isupper() for l in links):
        findings.append(Finding("link", 5, "Asks you to fix your account or payment through a link that isn't on any company "
                                "site we know. Open the company's own app or type its website yourself", m.start(), m.end(), norm[m.start():m.end()]))
        kinds.add("link")
        score, level = max(score, 5) + 2, "medium" if score < 8 else level
    # No brand we know, no phrase we know, but the shape of a bill scam: pay $X now, or else, through this link or number
    m = PAY_DEMAND.search(norm)
    if level == "low" and m and kinds & {"threat", "urgency"} and (PHONE.search(norm) or any(not _on_real_domain(l["url"]) for l in links)):
        findings.append(Finding("payment", 4, "Demands money with a deadline, through a link or number in the message. "
                                "Pay bills only from the company's own app or a bill you already have", m.start(), m.end(), norm[m.start():m.end()]))
        score, level = max(score, 4) + 1, "medium"
    if not kinds & ACTIONS and not links:
        level = "low"   # pressure words alone ("final notice", "late fee") with nothing to do through the message aren't a scam

    if len(keep) - 1 != len(original):                  # map offsets back past the invisible characters
        for f in findings:
            f.start, f.end = keep[f.start], keep[f.end - 1] + 1
            f.text = original[f.start:f.end]
    links = [{k: v for k, v in l.items() if k != "at"} for l in links]
    return {"score": score, "level": level, "findings": [asdict(f) for f in findings], "links": links, "script": script}


# What a scam needs you to do through the message itself: tap, pay, share, call, reply, move, or
# act on a story/threat/offer. A library's "final notice ... late fee" has none of these.
ACTIONS = {"remote_access", "link", "payment", "secrets", "callback", "reply_trick", "move_chat", "prepay", "upgrade", "family", "threat", "job",
           "investment", "ai_instruction", "prize", "refund", "toll"}


def match_script(kinds: set[str]) -> dict | None:
    """The known scam script these findings fit best, or None. strength = how many of the
    script's signals showed up (signature + supporting)."""
    best = None
    for name, signature, support, explain in SCRIPTS:
        if not (signature & kinds):
            continue
        strength = len(signature & kinds) + len(support & kinds)
        if not best or strength > best["strength"]:
            best = {"name": name, "explain": explain, "strength": strength,
                    "signals": sorted((signature | support) & kinds)}
    return best
