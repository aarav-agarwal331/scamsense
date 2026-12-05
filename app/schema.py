from typing import Literal
from pydantic import BaseModel, Field


class Verdict(BaseModel):
    risk: Literal["safe", "suspicious", "scam"]
    scam_type: str = Field(description="e.g. 'fake delivery notice', 'grandparent scam', 'phishing login', 'none'")
    summary: str = Field(description="One or two short sentences a 75-year-old would understand. No jargon.")
    red_flags: list[str] = Field(description="Each flag as a short plain sentence, quoting the exact words from the message where possible")
    what_to_do: list[str] = Field(description="2-4 concrete safe actions, e.g. 'Don't tap the link. Open the USPS app yourself.'")
    safe_reply: str = Field(description="What to reply, or 'Don't reply.'")
    family_alert: str = Field(description="A short text the user can forward to family warning them about this scam")


class Result(BaseModel):
    verdict: Verdict
    analysis: dict
    provider: str
