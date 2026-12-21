import time
from collections import defaultdict, deque
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from .analyzers import analyze
from .providers import RulesProvider, pick_provider
from .schema import Result
from . import xray as xr
from . import spar as sp
from typing import Literal

app = FastAPI(title="ScamSense")
provider = pick_provider()


class Check(BaseModel):
    text: str = Field(min_length=1, max_length=5000)


@app.get("/api/health")
def health():
    return {"provider": provider.name}


EXAMPLE = ("USPS: Your package is on hold due to an incomplete address. "
           "Update within 24 hours or it will be returned: https://usps-redelivery.top/track")


@app.get("/api/example")
def example():
    """Rule-based result for a sample text, so the page opens already marked up."""
    a = analyze(EXAMPLE)
    return {"text": EXAMPLE, **Result(verdict=RulesProvider().judge(EXAMPLE, a), analysis=a, provider="example").model_dump()}


@app.post("/api/check", response_model=Result)
def check(body: Check):
    a = analyze(body.text)
    try:
        v, used = provider.judge(body.text, a), provider.name
    except Exception:
        v, used = RulesProvider().judge(body.text, a), "rules (model unavailable)"
    return Result(verdict=v, analysis=a, provider=used)


class XrayIn(BaseModel):
    url: str = Field(min_length=3, max_length=2000)


_hits: dict = defaultdict(deque)


def _rate_limit(req: Request, per_min: int = 20):
    """Link X-ray makes real requests, so cap it per client (in memory; fine for one instance)."""
    who = (req.headers.get("x-forwarded-for", "").split(",")[0].strip() or (req.client.host if req.client else "?"))
    q, now = _hits[who], time.monotonic()
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= per_min:
        raise HTTPException(429, "Slow down a little: try again in a minute.")
    q.append(now)


@app.post("/api/xray")
def xray(body: XrayIn, req: Request):
    _rate_limit(req)
    return xr.xray(body.url)


@app.get("/api/xray/sample")
def xray_sample():
    """A recorded toll-scam chain, run through the real X-ray code with a fake network."""
    return xr.sample()


class Line(BaseModel):
    who: Literal["scammer", "you"]
    text: str = Field(max_length=600)


class SparIn(BaseModel):
    script: Literal["grandkid", "toll", "robux"]
    history: list[Line] = Field(default_factory=list, max_length=20)


@app.get("/api/spar/scripts")
def spar_scripts():
    return {k: {"title": v["title"], "you_are": v["you_are"], "sender": v["sender"]} for k, v in sp.SCRIPTS.items()}


@app.post("/api/spar")
def spar(body: SparIn, req: Request):
    _rate_limit(req, per_min=40)
    return sp.turn(body.script, [h.model_dump() for h in body.history], provider)


app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True), name="static")
