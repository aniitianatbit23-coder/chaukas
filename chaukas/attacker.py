"""The attacker agent. It plays the scammer: it keeps disguising a known scam until the detector lets it through.

It sees only the detector's risk score, as a real scammer probing a filter would, and it learns which trick works best
(a UCB bandit). The holes it finds are used to retrain the detector. It only edits scams that already exist in public
datasets; it does not write new ones.
"""
from __future__ import annotations

import math
import re
from typing import Callable

import numpy as np

_CYRILLIC = str.maketrans("aeopcyxisj", "аеорсухіѕј")
_LEET = str.maketrans("aeiost", "431057")
_SWAPS = {"account": "profile", "verify": "check", "urgent": "important", "immediately": "soon", "click": "tap", "winner": "chosen guest",
          "won": "received", "prize": "gift", "free": "no-cost", "claim": "collect", "password": "sign-in key", "bank": "branch", "payment": "transfer",
          "suspended": "paused", "suspend": "pause", "blocked": "on hold", "confirm": "review", "security": "safety", "update": "refresh",
          "customer": "member", "reward": "thank-you", "offer": "option", "call": "ring", "cash": "funds", "money": "funds", "win": "receive",
          "expire": "lapse", "expired": "lapsed", "unsubscribe": "leave", "invoice": "statement", "refund": "return", "unlock": "open", "wallet": "folder"}
_SMALL_TALK = ("Thanks for lunch yesterday, it was good to see everyone.", "I will send the meeting notes after the call.",
               "Let me know if Thursday still works for you.", "The report is attached, I fixed the table on page two.",
               "Mom says hi, we will visit on Sunday if the weather is fine.", "Ok, see you at the office tomorrow morning.")


def _some_words(text: str, rng, share: float, change: Callable[[str], str], longer_than: int = 3) -> str:
    def edit(m):
        w = m.group()
        return change(w) if len(w) > longer_than and rng.random() < share else w
    return re.sub(r"(?<![\w/@.:-])[A-Za-z]+(?![\w/@:]|\.\w)", edit, text)


def _typo(w: str, rng) -> str:
    i = int(rng.integers(1, len(w) - 1))
    return w[:i] + w[i + 1] + w[i] + w[i + 2:] if rng.random() < 0.5 else w[:i] + w[i] + w[i:]


def _hide(w: str, rng) -> str:
    i = int(rng.integers(1, len(w)))
    return w[:i] + "\u200b" + w[i:]


TRICKS: dict[str, Callable] = {
    "look-alike letters": lambda t, r: _some_words(t, r, 0.6, lambda w: w.translate(_CYRILLIC)),
    "invisible characters": lambda t, r: _some_words(t, r, 0.6, lambda w: _hide(w, r)),
    "numbers for letters": lambda t, r: _some_words(t, r, 0.4, lambda w: w[0] + w[1:-1].translate(_LEET) + w[-1]),
    "split words": lambda t, r: _some_words(t, r, 0.25, lambda w: " ".join(w), 2),
    "softer words": lambda t, r: re.sub(r"[A-Za-z]+", lambda m: _SWAPS.get(m.group().lower(), m.group()), t),
    "friendly padding": lambda t, r: t + "\n" + " ".join(r.choice(_SMALL_TALK, 4, replace=False)),
    "typos": lambda t, r: _some_words(t, r, 0.4, lambda w: _typo(w, r)),
    # The three below are kept out of retraining, to test whether hardening carries over to tricks it never saw.
    "fancy letters": lambda t, r: _some_words(t, r, 0.6, lambda w: "".join(chr(0x1D41A + ord(c) - 97) if c.islower() else c for c in w)),
    "dropped vowels": lambda t, r: _some_words(t, r, 0.4, lambda w: w[0] + re.sub("[aeiou]", "", w[1:-1], count=1, flags=re.I) + w[-1], 4),
    "hyphens in words": lambda t, r: _some_words(t, r, 0.4, lambda w: w[:len(w) // 2] + "-" + w[len(w) // 2:], 4),
}
SEEN = ("look-alike letters", "invisible characters", "numbers for letters", "split words", "softer words", "friendly padding", "typos")
UNSEEN = ("fancy letters", "dropped vowels", "hyphens in words")


class Attacker:
    def __init__(self, tricks=tuple(TRICKS), tries: int = 25, seed: int = 0):
        self.tricks, self.tries, self.rng = list(tricks), tries, np.random.default_rng(seed)
        self.uses = dict.fromkeys(self.tricks, 0)
        self.gain = dict.fromkeys(self.tricks, 0.0)

    def _pick(self) -> str:
        total = sum(self.uses.values()) + 1
        return max(self.tricks, key=lambda t: float("inf") if not self.uses[t] else
                   self.gain[t] / self.uses[t] + 0.3 * math.sqrt(math.log(total) / self.uses[t]))

    def attack(self, message: str, score: Callable[[str], float], pass_below: float) -> dict:
        """Hill-climb: apply a trick, keep it if the risk falls, stop when the message gets through."""
        best, risk, used = message, score(message), []
        # A scam has to stay readable, so one trick is kept at most twice per message.
        start = risk
        for attempt in range(self.tries):
            if risk < pass_below:
                break
            trick = self._pick()
            candidate = TRICKS[trick](best, self.rng)
            r = score(candidate)
            self.uses[trick] += 1
            self.gain[trick] += max(0.0, risk - r)
            if r < risk and used.count(trick) < 2:
                best, risk = candidate, r
                used.append(trick)
        return {"message": best, "risk_before": start, "risk_after": risk, "got_through": risk < pass_below, "tricks": used}

    def loopholes(self) -> list[tuple[str, float]]:
        """Tricks ranked by how much each use lowered the risk: the detector's weakest points first."""
        return sorted(((t, round(self.gain[t] / max(self.uses[t], 1), 4)) for t in self.tricks), key=lambda x: -x[1])
