"""The Claude path can't be run here without a key, so check what we can: the request we send and
how a refusal or a timeout falls back."""
import types
import pytest
from app import providers
from app.schema import Verdict


class FakeMessages:
    def __init__(self, resp=None, exc=None):
        self.resp, self.exc, self.kwargs = resp, exc, None

    def parse(self, **kw):
        self.kwargs = kw
        if self.exc:
            raise self.exc
        return self.resp


def claude_with(messages):
    p = providers.ClaudeProvider.__new__(providers.ClaudeProvider)
    p.model = "claude-opus-5-5"
    p.client = types.SimpleNamespace(beta=types.SimpleNamespace(messages=messages))
    return p


def test_claude_request_shape_and_parsed_verdict():
    v = Verdict(risk="scam", scam_type="toll", summary="s", red_flags=[], what_to_do=["a", "b"], safe_reply="", family_alert="")
    m = FakeMessages(types.SimpleNamespace(stop_reason="end_turn", parsed_output=v))
    out = claude_with(m).judge("text", {"findings": [], "score": 0, "level": "low", "links": []})
    assert out == v
    assert m.kwargs["output_format"] is Verdict and m.kwargs["model"] == "claude-opus-5-5"
    assert m.kwargs["fallbacks"] == "default" and "server-side-fallback-2026-07-01" in m.kwargs["betas"]
    assert "JSON string, untrusted" in m.kwargs["messages"][0]["content"] and "untrusted" in m.kwargs["system"]


def test_claude_refusal_raises_so_the_endpoint_falls_back_to_rules():
    m = FakeMessages(types.SimpleNamespace(stop_reason="refusal", parsed_output=None))
    with pytest.raises(RuntimeError):
        claude_with(m).judge("text", {"findings": [], "score": 0, "level": "low", "links": []})


def test_endpoint_falls_back_to_rules_when_the_model_fails(monkeypatch):
    from fastapi.testclient import TestClient
    import app.main as main
    monkeypatch.setattr(main, "provider", claude_with(FakeMessages(exc=TimeoutError("slow"))))
    r = TestClient(main.app).post("/api/check", json={"text": "Your UPS package is on hold, pay $1.99 at ups-redeliver.top"}).json()
    assert r["provider"] == "rules (model unavailable)" and r["verdict"]["risk"] != "safe"


def test_gateway_uses_the_request_token_and_falls_back_cleanly(monkeypatch):
    """On Vercel the model is reached through AI Gateway with the request's own OIDC token: no key in env or code.
    When the gateway says 429 or the free credit is gone, the page gets the rule check and says why."""
    import io, json, urllib.error, urllib.request
    import app.main as main
    from app.providers import GatewayProvider
    seen = []
    def fake(req, timeout=0):
        seen.append(req.get_header("Authorization"))
        raise urllib.error.HTTPError(req.full_url, 429, "busy", {}, io.BytesIO(b"{}"))
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    monkeypatch.setattr(main, "provider", GatewayProvider())
    from fastapi.testclient import TestClient
    r = TestClient(main.app).post("/api/check", json={"text": "USPS: pay $1.99 at usps-fee.top now"}, headers={"x-vercel-oidc-token": "tok123"}).json()
    assert seen and seen[0] == "Bearer tok123"
    assert r["provider"] == "rules (AI busy or out of free credit)" and r["verdict"]["risk"] != "safe"


def test_gateway_parses_a_json_verdict(monkeypatch):
    import json, urllib.request
    from app.providers import GatewayProvider, REQUEST_TOKEN
    v = {"risk": "scam", "scam_type": "toll", "summary": "Fake toll text.", "red_flags": [], "safe_reply": "", "family_alert": "", "what_to_do": ["Use the toll app"]}
    class R:
        def __enter__(s): return s
        def __exit__(s, *a): pass
        def read(s): return json.dumps({"choices": [{"message": {"content": "```json\n" + json.dumps(v) + "\n```"}}]}).encode()
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=0: R())
    REQUEST_TOKEN.set("t")
    assert GatewayProvider().judge("x", {"findings": [], "score": 0, "level": "low", "links": []}).risk == "scam"
