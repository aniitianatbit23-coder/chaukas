"""Turn evidence into one of three verdicts. Plain code, no language model, so no message can talk it out of a verdict."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache

import numpy as np

from .evidence import Evidence
from .models import WEIGHTS

SCAM, VERIFY, CLEAR = "SCAM", "VERIFY FIRST", "NO RED FLAGS FOUND"
INPUTS = ("text_logit", "link_logit", "proof", "strong", "weak", "disguised")


def inputs(text_risk: float | None, link_risk: float | None, evidence: list[Evidence]) -> np.ndarray:
    """The six numbers the final model sees. Unknown risks count as neutral."""
    logit = lambda p: 0.0 if p is None else float(np.log(np.clip(p, 1e-3, 1 - 1e-3) / (1 - np.clip(p, 1e-3, 1 - 1e-3))))  # noqa: E731
    count = lambda level: sum(e.level == level and not e.tag.startswith(("mail:", "text:", "disguise")) for e in evidence)  # noqa: E731
    return np.array([logit(text_risk), logit(link_risk), min(count("proof"), 2), min(count("strong"), 3), min(count("weak"), 4),
                     any(e.tag == "disguise" for e in evidence)], dtype=float)


@lru_cache(1)
def settings() -> dict:
    return json.loads((WEIGHTS / "judge.json").read_text())


def risk(x: np.ndarray, s: dict | None = None) -> float:
    s = s or settings()
    return float(1 / (1 + np.exp(-(np.dot(s["weights"], x) + s["bias"]))))


@dataclass
class Verdict:
    label: str
    risk: float
    reasons: list[Evidence] = field(default_factory=list)


def decide(text_risk: float | None, link_risk: float | None, evidence: list[Evidence], s: dict | None = None) -> Verdict:
    """Learned risk first, then floors: some findings settle the matter whatever the model thinks."""
    s = s or settings()
    r = risk(inputs(text_risk, link_risk, evidence), s)
    levels = [e.level for e in evidence]
    # Wording alone never convicts. Real bank messages read a lot like fake ones; the difference is in what they ask for.
    acts = [e for e in evidence if e.level != "info" and not e.tag.startswith("text:")]
    if acts:
        label = SCAM if r >= s["scam_at"] else VERIFY if r >= s["verify_at"] else CLEAR
    else:
        label = VERIFY if r >= s["scam_at"] else CLEAR
    if "proof" in levels:
        label = SCAM
    elif label == CLEAR and ("strong" in levels or levels.count("weak") >= 2 or any(e.tag == "link:model" for e in evidence)):
        label = VERIFY
    order = {"proof": 0, "strong": 1, "weak": 2, "info": 3}
    return Verdict(label, r, sorted(evidence, key=lambda e: order[e.level]))
