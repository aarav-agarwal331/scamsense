# Vercel entry point: the whole FastAPI app (API + static UI) runs as one Python function.
import os
os.environ.setdefault("SCAMSENSE_CACHE", "/tmp/domain-age.json")   # the deploy's disk is read-only except /tmp
from app.main import app  # noqa: E402,F401
