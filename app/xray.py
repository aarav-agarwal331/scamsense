"""Link X-ray: follow a link's redirect chain on the server, so the user never has to open it.

Safety rules (this endpoint fetches URLs that strangers wrote, so it is an SSRF target):
- only http/https, only ports 80/443, no user:password@ in the URL
- every hop's hostname is resolved here and *every* address must be public; private,
  loopback, link-local, carrier-grade NAT, multicast, reserved and cloud-metadata addresses
  are refused, and the check is repeated on every hop
- the connection goes to the address we checked (no second DNS lookup to rebind)
- at most 8 hops, short timeouts, a 15 s budget for the whole chain, 512 KB read cap
- GET only, no cookies kept, no JavaScript run (JS redirects are read as text, never executed)
"""
import ipaddress, itertools, json, os, re, socket, time, zlib
from dataclasses import dataclass, field, asdict
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit
import httpx
from .analyzers import BRANDS, SHORTENERS, _registrable, inspect_url, unwrap

MAX_HOPS = 8
READ_CAP = 512 * 1024
BUDGET_S = 15.0
AGE_CACHE_MAX = 5000
UA = "Mozilla/5.0 (compatible; ScamSense-LinkXray/2.0; no cookies, no JavaScript)"
METADATA = {ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("fd00:ec2::254"), ipaddress.ip_address("100.100.100.200")}
NICE = {"paypal": "PayPal", "usps": "USPS", "ups": "UPS", "fedex": "FedEx", "irs": "IRS", "wellsfargo": "Wells Fargo",
        "bankofamerica": "Bank of America", "ezpass": "E-ZPass", "sunpass": "SunPass", "fastrak": "FasTrak",
        "royalmail": "Royal Mail", "icloud": "iCloud"}
BRAND_NAMES = {**{b: b for b in BRANDS}, "e-zpass": "ezpass", "ezpass": "ezpass", "sunpass": "sunpass", "fastrak": "fastrak",
               "wells fargo": "wellsfargo", "bank of america": "bankofamerica", "apple id": "apple", "royal mail": "royalmail"}
REAL_DOMAINS = BRANDS            # one brand table, shared with the text analyzer


class Blocked(Exception):
    pass


@dataclass
class Hop:
    url: str
    host: str = ""
    ip: str = ""
    status: int = 0
    how: str = "start"          # how we got here: start | redirect | meta-refresh | js-redirect
    end: str = ""               # set on the last hop: final | blocked | error
    note: str = ""
    warnings: list = field(default_factory=list)


def check_ip(ip: ipaddress._BaseAddress) -> None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip in METADATA:
        raise Blocked("points at a cloud metadata address")
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local or ip.is_private:
        raise Blocked(f"points inside a private network ({ip})")


def resolve_public(host: str, port: int, resolver=socket.getaddrinfo) -> str:
    """Resolve and vet every address; return the one we will connect to."""
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        check_ip(ip)
        return str(ip)
    except ValueError:
        pass
    try:
        infos = resolver(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise Blocked("the domain doesn't exist (no DNS record)")
    except OSError:
        # Vercel's sandbox answers some failed lookups with EBUSY instead of "not found"
        raise Blocked("we couldn't look the domain up (it may not exist any more); scam domains are often taken down fast, so this proves nothing")
    addrs = [ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos]
    if not addrs:
        raise Blocked("the domain doesn't exist (no DNS record)")
    for a in addrs:
        check_ip(a)         # all of them, so a mixed public/private answer can't slip through
    v4 = [a for a in addrs if a.version == 4]
    return str((v4 or addrs)[0])


def vet_url(url: str) -> tuple:
    try:
        p = urlsplit(url)
        p.port  # raises on a junk port like :99999
    except ValueError:
        raise Blocked("has a broken address")
    if p.scheme not in ("http", "https"):
        raise Blocked(f"isn't a web link ({p.scheme or 'no scheme'}:)")
    if p.username or p.password or "@" in p.netloc:
        raise Blocked("hides a user name in the address (the part before @), a classic disguise")
    if not p.hostname:
        raise Blocked("has no domain")
    port = p.port or (443 if p.scheme == "https" else 80)
    if port not in (80, 443):
        raise Blocked(f"uses an unusual port ({port})")
    return p, port


class PageReader(HTMLParser):
    """Pulls out only what the X-ray shows: title, forms, refresh/JS redirects, visible brand names."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self._in_title, self._skip, self._titled = "", False, 0, False
        self.headline = ""
        self.refresh = None
        self.password = self.card = self.login = False
        self.forms, self.post_forms, self.text = 0, 0, []
        self.js_targets = []

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "title" and not self._titled:
            self._in_title = True
        elif tag == "svg":
            self._skip += 1
        elif tag in ("script", "style"):
            self._skip += 1
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", a.get("content", ""), re.I)
            if m:
                self.refresh = m.group(1).strip()
        elif tag == "form":
            self.forms += 1
            if a.get("method", "get").lower() == "post":
                self.post_forms += 1
        elif tag == "input":
            kind = a.get("type", "text").lower()
            blob = " ".join([a.get("name", ""), a.get("id", ""), a.get("autocomplete", ""), a.get("placeholder", "")]).lower()
            if kind == "password":
                self.password = True
            if re.search(r"cc-|card|cvv|cvc|ccnum|expir", blob):
                self.card = True
            if re.search(r"user|email|login|account|phone", blob):
                self.login = True

    def handle_endtag(self, tag):
        if tag == "title" and self._in_title:
            self._in_title, self._titled = False, True
        elif tag in ("script", "style", "svg") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif self.lasttag == "script":
            for m in re.finditer(r"(?:window\.|document\.)?location(?:\.href)?\s*(?:=|\.replace\(|\.assign\()\s*['\"]([^'\"]+)['\"]", data):
                self.js_targets.append(m.group(1))
        elif not self._skip and len(self.text) < 400:
            t = data.strip()
            if t:
                self.text.append(t)
                if self.lasttag in ("h1", "h2") and not self.headline:
                    self.headline = t


def impersonates(final_host: str, page: PageReader) -> str | None:
    """A brand named in the page's title or headline, on a page that asks for something
    (a password, card details, or a login sent by POST), on a domain that isn't the brand's. Pages that only mention
    a brand (news, a logo wall, a search box on an encyclopedia page) don't count."""
    if not (page.password or page.card or (page.post_forms and page.login)):
        return None
    reg = _registrable(final_host)
    words = (page.title + " " + page.headline).lower()
    for label, key in BRAND_NAMES.items():
        if re.search(rf"\b{re.escape(label)}\b", words):
            real = REAL_DOMAINS.get(key, [])
            if real and not any(reg == r or reg.endswith("." + r) for r in real):
                return NICE.get(key, key.title())
    return None


_AGE_CACHE: dict = {}
# On Vercel only /tmp is writable
_AGE_FILE = Path(os.getenv("SCAMSENSE_CACHE") or ("/tmp/domain-age.json" if os.getenv("VERCEL")
                 else Path(__file__).resolve().parent.parent / "data" / "domain-age.json"))


def domain_age_days(reg: str, fetch=None) -> int | None:
    """Days since the domain was registered, from public RDAP. Cached; None if unknown.
    Turn off with SCAMSENSE_RDAP=0 (the hosted build keeps it on)."""
    if fetch:   # injected lookups (tests, the recorded sample) never touch the shared cache
        try:
            born = next((e["eventDate"][:10] for e in fetch(reg).get("events", []) if e.get("eventAction") == "registration"), None)
        except Exception:
            return None
        return _age(born)
    if os.getenv("SCAMSENSE_RDAP", "1") == "0":
        return None
    if not _AGE_CACHE and _AGE_FILE.exists():
        try:
            _AGE_CACHE.update(json.loads(_AGE_FILE.read_text()))
        except Exception:
            pass
    if reg in _AGE_CACHE:
        born = _AGE_CACHE[reg]
    else:
        born = None
        try:
            data = httpx.get(f"https://rdap.org/domain/{reg}", timeout=4, follow_redirects=True,
                                                      headers={"User-Agent": UA, "Accept": "application/rdap+json"}).json()
            for ev in data.get("events", []):
                if ev.get("eventAction") == "registration":
                    born = ev["eventDate"][:10]
        except Exception:
            return None
        if len(_AGE_CACHE) >= AGE_CACHE_MAX:          # strangers choose these domains: keep it bounded
            _AGE_CACHE.pop(next(iter(_AGE_CACHE)))
        _AGE_CACHE[reg] = born
        try:
            _AGE_FILE.parent.mkdir(parents=True, exist_ok=True)
            _AGE_FILE.write_text(json.dumps(_AGE_CACHE))
        except Exception:
            pass
    return _age(born)


def _age(born: str | None) -> int | None:
    if not born:
        return None
    return max(0, int((time.time() - time.mktime(time.strptime(born, "%Y-%m-%d"))) // 86400))


def _read_capped(r: httpx.Response, deadline: float) -> bytes:
    """Read at most READ_CAP bytes *after* decompression, pulling compressed bytes ourselves so a
    small gzip bomb can't expand into memory first."""
    enc = r.headers.get("content-encoding", "").lower().strip()
    d = zlib.decompressobj(16 + zlib.MAX_WBITS if enc == "gzip" else zlib.MAX_WBITS) if enc in ("gzip", "deflate") else None
    if enc and enc != "identity" and not d:
        return None                     # br, zstd…: we asked for gzip/deflate only, so we can't read it
    out, raw = b"", 0
    try:
        chunks = r.iter_raw(16384)
        first = next(chunks, b"")
    except httpx.StreamConsumed:        # a response built in memory (the recorded sample, tests)
        return r.content[:READ_CAP]
    for chunk in itertools.chain([first], chunks):
        raw += len(chunk)
        out += d.decompress(chunk, READ_CAP - len(out)) if d else chunk[:READ_CAP - len(out)]
        if len(out) >= READ_CAP or raw >= READ_CAP or time.monotonic() > deadline:
            break
    return out[:READ_CAP]


def _fetch(url: str, ip: str, host: str, transport=None, deadline=0.0) -> tuple:
    p = urlsplit(url)
    netloc_ip = f"[{ip}]" if ":" in ip else ip
    if p.port:
        netloc_ip += f":{p.port}"
    pinned = urlunsplit((p.scheme, netloc_ip, p.path or "/", p.query, ""))
    left = max(1.0, deadline - time.monotonic())
    timeout = httpx.Timeout(min(5.0, left), connect=min(3.0, left))
    with httpx.Client(transport=transport, timeout=timeout, follow_redirects=False, verify=True, trust_env=False) as c:
        req = c.build_request("GET", pinned, headers={"Host": p.netloc.split("@")[-1], "User-Agent": UA,
                                                       "Accept": "text/html,*/*;q=0.5", "Accept-Language": "en",
                                                       "Accept-Encoding": "gzip, deflate"},
                              extensions={"sni_hostname": host})
        r = c.send(req, stream=True)
        try:
            body = b""
            if "html" in r.headers.get("content-type", "") or not r.headers.get("content-type"):
                body = _read_capped(r, deadline)
            return r.status_code, r.headers.get("location"), None if body is None else body.decode(r.encoding or "utf-8", "replace"), \
                r.headers.get("content-type", "").split(";")[0].strip().lower()
        finally:
            r.close()


def xray(url: str, transport=None, resolver=socket.getaddrinfo, age_fetch=None) -> dict:
    url = url.strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*:", url, re.I):
        url = "https://" + url      # typed without a scheme: don't blame the link for an http:// we added ourselves
    hops, page, deadline = [], None, time.monotonic() + BUDGET_S
    current, how = url, "start"
    for _ in range(MAX_HOPS + 1):
        hop = Hop(url=current, how=how)
        hops.append(hop)
        try:
            p, port = vet_url(current)
            hop.host = p.hostname
            hop.warnings = inspect_url(current)
            inner = unwrap(current)
            if inner and len(hops) <= MAX_HOPS:
                # google.com/url?q=…: the wrapper's own page is a "Redirect Notice"; the click goes to the address inside
                hop.note = "a redirect wrapper: the real address is written inside the link"
                current, how = inner, "unwrapped"
                continue
            if len(hops) > MAX_HOPS:
                raise Blocked(f"redirects more than {MAX_HOPS} times, so we stopped following it")
            if time.monotonic() > deadline:
                raise Blocked("took too long to answer, so we stopped")
            hop.ip = resolve_public(p.hostname, port, resolver)
            status, location, body, ctype = _fetch(current, hop.ip, p.hostname, transport, deadline)
            hop.status = status
        except Blocked as e:
            hop.end, hop.note = "blocked", str(e)
            break
        except httpx.HTTPError as e:
            hop.end, hop.note = "error", _plain_error(e)
            break
        except OSError:
            hop.end, hop.note = "error", "the connection failed before the site answered"
            break
        if 300 <= status < 400 and location:
            current, how = urljoin(current, location), "redirect"
            continue
        if status >= 400:
            hop.end = "unseen"
            hop.note = (f"the page isn't there ({status}); scam pages are often taken down fast, so this proves nothing" if status in (404, 410)
                        else f"the site refused to show us the page ({status}); some scam kits hide from bots, so this proves nothing")
            break
        if ctype and not any(x in ctype for x in ("html", "text/", "json", "xml")):
            hop.end, hop.note = "download", f"it downloads a file ({ctype}) instead of opening a page"
            break
        if body is None:
            hop.end = "unseen"
            hop.note = "the site sent the page in a compression we didn't ask for and can't read, so we couldn't see it"
            break
        page = PageReader()
        try:
            page.feed(body)
        except Exception:
            pass
        bot_wall = re.search(r"browser is (out of date|outdated|not supported)|something went wrong|enable javascript|"
                             r"just a moment|access denied|are you a robot|verify you are human|attention required", page.title + " " + page.headline, re.I)
        if bot_wall and not (page.password or page.card):
            hop.end = "unseen"
            hop.note = "the site showed us a bot check or an error page instead of the real page, so we couldn't see what a person would"
            page = None
            break
        if status in (202, 204) or (not page.refresh and not page.js_targets and not page.forms
                                    and not page.title.strip() and len(" ".join(page.text)) < 40):
            hop.end = "unseen"
            hop.note = "the site showed us an empty page (often a bot check), so we couldn't see what a person would"
            page = None
            break
        if page.refresh:
            current, how = urljoin(current, page.refresh), "meta-refresh"
            continue
        if page.js_targets and not page.forms:
            current, how = urljoin(current, page.js_targets[0]), "js-redirect"
            hop.note = "the page sends you on with JavaScript; we read the address but never ran the script"
            continue
        hop.end = "final"
        break
    return summarize(url, hops, page, age_fetch)


def _plain_error(e: Exception) -> str:
    s = str(e).lower()
    if "wrong version" in s or "record layer" in s or "packet length" in s:
        return "doesn't speak secure https on that port"
    if "certificate" in s or "ssl" in s:
        return "we couldn't verify its security certificate (it may be misconfigured, or fake)"
    if "timed out" in s or isinstance(e, httpx.TimeoutException):
        return "didn't answer in time"
    return "couldn't be reached"


def summarize(url: str, hops: list, page: PageReader | None, age_fetch=None) -> dict:
    last = hops[-1]
    final = {"reached": last.end == "final", "host": last.host, "status": last.status}
    signs = []
    if page and last.end == "final":
        t = " ".join(page.title.split())
        final.update(title=t if len(t) <= 120 else t[:120].rsplit(" ", 1)[0] + "…", password=page.password, card=page.card,
                     login=page.login or page.password, forms=page.forms)
        brand = impersonates(last.host, page)
        final["impersonates"] = brand
        if brand:
            signs.append(f"The page says it's {brand}, but it isn't on {brand}'s real website")
    asks = []
    if page and last.end == "final":
        if page.card:
            asks.append("It asks for card details")
        if page.password:
            asks.append("It asks for a password")
    regs = []
    for h in hops:
        if h.host:
            r = _registrable(h.host)
            if not regs or regs[-1] != r:
                regs.append(r)
    if any(_registrable(h.host) in SHORTENERS for h in hops if h.host):
        signs.append("A link shortener hides the real address")
    unknown = [r for r in regs if not any(r in real for real in BRANDS.values())]
    if len(unknown) >= 3:               # sign-in flows hop between a brand's own sites; that's normal
        signs.append(f"It bounces through {len(regs)} different websites")
    if last.host and last.end == "final":
        age = domain_age_days(_registrable(last.host), age_fetch)
        final["age_days"] = age
        if age is not None and age < 90:
            signs.append(f"The final website was registered only {age} days ago")
    for w in (last.warnings or []):
        if "isn't secure" in w and len(last.warnings) == 1:
            continue                     # plain http alone isn't a scam sign worth a warning stamp
        signs.append("The final address " + w)
    if last.end == "download":
        signs.append("The link starts a file download (" + last.note.split("(")[1].split(")")[0] + "), not a web page")
    if last.end == "blocked":
        signs.append("We stopped: " + last.note)
    # A login or card form is normal on a real site; it only matters next to another sign.
    if signs:
        signs += asks
    young = any("registered only" in s for s in signs)
    danger = bool(final.get("impersonates")) or (asks and len(signs) >= 2) or (young and len(signs) >= 2)
    if last.end == "download" and any(x in last.note for x in ("android.package", "msdownload", "x-msi", "octet-stream", "x-apple-diskimage")):
        danger = True                   # an app or program from a link in a text is how phones get malware
    verdict = "dangerous" if danger else "suspicious" if signs else "unseen" if last.end in ("unseen", "error") else "no-signs"
    return {"url": url, "hops": [asdict(h) for h in hops], "final": final, "signs": signs, "verdict": verdict}


# --- a recorded chain for the demo, run through the real code path with a fake network --------
SAMPLE_URL = "https://bit.ly/3Ez-Toll"
_SAMPLE = {
    "bit.ly": (301, "https://trk.clickmeter-go.com/c/88f1?src=sms", ""),
    "trk.clickmeter-go.com": (302, "http://ezpass-tollservice.icu/pay?ref=sms", ""),
    "ezpass-tollservice.icu": (200, None, '<meta http-equiv="refresh" content="0; url=https://ezpass-tollservice.icu/secure/login.php">'),
    "ezpass-tollservice.icu/secure": (200, None, """<html><head><title>E-ZPass | Pay Outstanding Toll</title></head><body>
        <h1>E-ZPass Customer Service Center</h1><p>You have an unpaid toll balance of $4.35.</p>
        <form><input name="card_number" autocomplete="cc-number"><input name="exp"><input name="cvv"><input type="password" name="pin"></form>
        </body></html>"""),
}


def sample() -> dict:
    def handler(req: httpx.Request):
        host, path = req.headers["host"], req.url.path
        key = host + "/secure" if path.startswith("/secure") else host
        status, loc, body = _SAMPLE[key]
        return httpx.Response(status, headers={"location": loc} if loc else {"content-type": "text/html"}, text=body)
    # The fake network still goes through resolve_public(), so it answers with public addresses
    # (from 93.184.216.0/24); the UI labels this chain as a recorded example.
    resolver = lambda host, port, **kw: [(socket.AF_INET, 0, 0, "", (f"93.184.216.{len(host) * 7 % 250 + 1}", port))]
    out = xray(SAMPLE_URL, transport=httpx.MockTransport(handler), resolver=resolver,
               age_fetch=lambda reg: {"events": [{"eventAction": "registration", "eventDate": _days_ago(7)}]} if "icu" in reg else {})
    out["sample"] = True
    return out



def _days_ago(n: int) -> str:
    return time.strftime("%Y-%m-%dT00:00:00Z", time.gmtime(time.time() - n * 86400))
