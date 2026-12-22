"""The one thing every tool returns, so that every verdict can be traced back to findings."""
from __future__ import annotations

from dataclasses import asdict, dataclass

LEVELS = ("info", "weak", "strong", "proof")


@dataclass
class Evidence:
    tool: str
    finding: str
    level: str = "info"      # info = context only; weak, strong, proof = how much it points to a scam
    tag: str = ""            # machine-readable name, e.g. "ask:otp"
    quote: str = ""          # the exact words or link that triggered it
    source: str = ""         # official page that backs the rule, when there is one

    def __post_init__(self):
        if self.level not in LEVELS:
            raise ValueError(f"unknown level {self.level!r}")

    def dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v}
