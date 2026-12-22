"""The two learned parts: a text model and a link model. Both return the probability of a scam."""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np

from .links import FIND, features, parts
from .normalize import repair_typos, undisguise

WEIGHTS = Path(__file__).parent / "weights"
MAX_CHARS = 2000


def clean(text: str) -> str:
    """What the text model sees: undisguised lower-case words, nothing else.

    Links, amounts and numbers become placeholder words, and all punctuation goes. The first version of this model kept
    punctuation and learned that " , " (a quirk of one honest dataset) means safe. It has to learn wording, not format.
    """
    text = FIND.sub(" linkword ", undisguise(text[: MAX_CHARS * 2])[0]).lower()
    text = re.sub(r"[₹$£€]\s?[\d,.]+|\b(?:rs|inr|usd)\.?\s?[\d,.]+", " moneyword ", text)
    text = re.sub(r"\d[\d,.:/-]*", " ", text)
    return " ".join(re.findall(r"[a-z]{2,}", text))[:MAX_CHARS]


def link_text(url: str) -> str:
    p = parts(url)
    return f"{p['host']} {p['path'][:80]}"


@lru_cache(1)
def load(name: str = "models.joblib") -> dict:
    return joblib.load(WEIGHTS / name)


def readable(text: str, bundle: dict | None = None) -> tuple[str, list[str]]:
    """Undo disguises and typos. Returns the text the rules should read, and the disguises found."""
    plain, tricks = undisguise(text)
    b = bundle or load()
    fixed = repair_typos(plain, b["known_words"], b["spelling"])
    # In honest validation messages this happens 0 to 3 times in 1,000. After one round of planted typos, 88% of the time.
    repaired = sum(x != y for x, y in zip(plain.split(), fixed.split()))
    if repaired >= 3 and repaired > 0.1 * len(plain.split()):
        tricks.append("many misspelt words")
    return fixed, tricks


def text_risk(texts: list[str], bundle: dict | None = None) -> np.ndarray:
    """Average of two views: the whole message, and its most suspicious stretch of 20 words.

    The attacker agent found that a few friendly sentences after a scam were enough to water it down. The second view
    closes that hole, because padding cannot make the bad part look better.
    """
    b = bundle or load()
    model, parts_, owner = b["text"], [], []
    full = [clean(readable(t[:MAX_CHARS * 2], b)[0]) for t in texts]
    for i, t in enumerate(full):
        words = t.split()
        for k in range(0, max(1, len(words) - 10), 10):
            parts_.append(" ".join(words[k:k + 20]))
            owner.append(i)
    worst = np.zeros(len(texts))
    np.maximum.at(worst, owner, model.predict_proba(parts_)[:, 1])
    return (model.predict_proba(full)[:, 1] + worst) / 2


def link_risk(urls: list[str], bundle: dict | None = None) -> np.ndarray:
    if not urls:
        return np.zeros(0)
    b = bundle or load()
    trees = b["link_trees"].predict_proba(np.stack([features(u) for u in urls]))[:, 1]
    chars = b["link_chars"].predict_proba([link_text(u) for u in urls])[:, 1]
    return (trees + chars) / 2
