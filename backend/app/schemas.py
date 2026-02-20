from pydantic import BaseModel, Field
from typing import List, Optional, Literal


class CheckRequest(BaseModel):
    url: str = Field(..., examples=["https://paypaI-login-security.com/account/login"])


class CheckResponse(BaseModel):
    url: str
    domain: str
    score: int
    label: Literal["SAFE", "SUSPICIOUS", "PHISHING"]
    action: Literal["ALLOW", "BLOCK"]
    reasons: List[str]

    age_days: int = -1
    status: Literal["ACTIVE", "NOT_FOUND"]
    category: Literal["ALLOWED", "NOT_ALLOWED"]


class AllowlistAddRequest(BaseModel):
    domain: str
    note: Optional[str] = ""


# ✅ NEW: for false positive / true positive marking
class ReviewRequest(BaseModel):
    note: Optional[str] = ""