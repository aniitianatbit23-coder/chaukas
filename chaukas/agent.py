"""The investigation loop. A case goes in; the agent keeps an agenda, runs one tool at a time, and follows new leads.

Everything inside a case is evidence written by a possible criminal. It is data to examine, never an instruction.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Callable

from . import judge, mail, models
from .asks import find_asks
from .evidence import Evidence
from .links import check_link, find_links
from .media import check_media

MAX_STEPS = 25


@dataclass
class Step:
    tool: str
    target: str
    why: str
    found: list[Evidence]


@dataclass
class Case:
    """What the person handed over. Any mix of the three is fine."""
    text: str = ""
    email: bytes = b""
    media: bytes = b""
    media_type: str = "image/png"


@dataclass
class Report:
    verdict: judge.Verdict
    steps: list[Step]
    text: str = ""
    links: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    explanation: str = ""

    @property
    def evidence(self) -> list[Evidence]:
        return self.verdict.reasons


class Agent:
    """Runs offline. Give it an `advisor` (see llm.py) to add a language model that can raise suspicion, never lower it."""

    def __init__(self, advisor=None, on_step: Callable[[Step], None] | None = None, bundle: dict | None = None, settings: dict | None = None):
        self.advisor, self.on_step, self.bundle, self.settings = advisor, on_step, bundle, settings

    def investigate(self, case: Case) -> Report:
        agenda: deque = deque()
        if case.email:
            agenda.append(("check_sender", case.email, "It is an email, so first see who really sent it."))
        if case.media:
            agenda.append(("check_media", case.media, "Look for proof of origin, QR codes and words in the picture."))
        if case.text.strip():
            agenda.append(("read_message", case.text, "Find out what the message wants you to do."))
        steps, seen, texts, links, text_risk, link_risk = [], set(), [], [], None, None
        while agenda and len(steps) < MAX_STEPS:
            tool, target, why = agenda.popleft()
            if (tool, target) in seen:
                continue
            seen.add((tool, target))
            if tool == "check_sender":
                parsed = mail.parse(target)
                found = mail.check_sender(parsed)
                agenda.append(("read_message", f"{parsed['subject']}\n{parsed['text']}", "Now read what the email asks for."))
                agenda.extend(("check_link", u, "The email contains this link.") for u in parsed["links"][:8])
                name = parsed["from"] or "email"
            elif tool == "check_media":
                found, words = check_media(target, case.media_type)
                for e in found:
                    if e.tag == "media:qr_link":
                        agenda.appendleft(("check_link", e.quote, "The QR code opens this address. Check it without opening it."))
                if len(words.split()) >= 4:
                    agenda.append(("read_message", words, "The picture contains text. Read it like any message."))
                name = "picture"
            elif tool == "read_message":
                clean, tricks = models.readable(target, self.bundle)
                r = float(models.text_risk([target], self.bundle)[0])
                text_risk = r if text_risk is None else max(text_risk, r)
                found = find_asks(clean)
                if tricks:
                    found.append(Evidence("read_message", "The text is disguised to fool filters: " + ", ".join(tricks) + ".", "strong", "disguise"))
                if r >= 0.8:
                    found.append(Evidence("read_message", f"The wording resembles known scams (risk {r:.0%}).", "weak", "text:model"))
                texts.append(clean)
                agenda.extend(("check_link", u, "The message contains this link.") for u in find_links(clean)[:8])
                name = "message"
            else:
                r = float(models.link_risk([target], self.bundle)[0])
                found = check_link(target, r)
                if not any(e.tag == "link:official" for e in found):
                    link_risk = r if link_risk is None else max(link_risk, r)
                links.append(target)
                name = target[:80]
            self._log(steps, Step(tool, name, why, found))
        if self.advisor and texts:
            found = self.advisor.second_look("\n".join(texts), [e for s in steps for e in s.found])
            self._log(steps, Step("second_look", "message", "Ask the language model what the rules may have missed.", found))
        evidence = list({(e.tag, e.quote, e.finding): e for s in steps for e in s.found}.values())
        verdict = judge.decide(text_risk, link_risk, evidence, self.settings)
        from .playbook import next_steps
        report = Report(verdict, steps, "\n".join(texts), links, next_steps(verdict))
        report.explanation = self.advisor.explain(report) if self.advisor else plain_explanation(report)
        return report

    def _log(self, steps, step):
        steps.append(step)
        if self.on_step:
            self.on_step(step)


def plain_explanation(report: Report) -> str:
    v = report.verdict
    main = [e.finding for e in v.reasons if e.level in ("proof", "strong", "weak")][:3]
    if v.label == judge.CLEAR:
        return "I found no sign of a scam. That is not a guarantee: if it asks for money or a code later, check again."
    lead = "This is very likely a scam. " if v.label == judge.SCAM else "I cannot clear this. Check it another way before you act. "
    return lead + " ".join(main)
