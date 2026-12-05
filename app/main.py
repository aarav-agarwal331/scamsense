from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from .analyzers import analyze
from .providers import RulesProvider, pick_provider
from .schema import Result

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


app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True), name="static")
