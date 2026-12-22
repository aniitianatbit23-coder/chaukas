"""What to do next. Contact points are the official Indian ones; every step is for the person to take, not the agent."""
from __future__ import annotations

from datetime import datetime

from .judge import CLEAR, SCAM, Verdict

HELPLINE, PORTAL, CHAKSHU = "1930", "https://cybercrime.gov.in", "https://sancharsaathi.gov.in"


def next_steps(v: Verdict) -> list[str]:
    tags = {e.tag for e in v.reasons}
    if v.label == CLEAR:
        return ["Nothing to do now. Still open your bank or shopping app yourself instead of using a link in a message."]
    steps = ["Do not pay, reply, click or share any code."]
    if "claim:digital_arrest" in tags:
        steps.append("Hang up. No Indian agency arrests anyone on a phone or video call. Tell someone you trust right now.")
    if "ask:remote_app" in tags:
        steps.append("If you already installed the app: switch off mobile data and Wi-Fi, uninstall it, and call your bank from another phone.")
    if "claim:known_person" in tags:
        steps.append("Call the person on the number you already had. Do not use the new one.")
    if tags & {"ask:pin_to_receive", "media:upi_qr"}:
        steps.append("Receiving money never needs a PIN or a QR scan. Reject the request in your UPI app.")
    if any(t.startswith(("link:", "mail:")) for t in tags) or "claim:account_threat" in tags:
        steps.append("To check if it is true, type the official address yourself or use the number on your card. Never use the contact in the message.")
    if v.label == SCAM:
        steps.append(f"Money already gone? Call {HELPLINE} at once, then report at {PORTAL}. The sooner you report, the better the chance to freeze it.")
        steps.append(f"Nothing lost? Report the number or message on Chakshu: {CHAKSHU}.")
    return steps


def complaint_draft(report, when: datetime | None = None) -> str:
    """A draft the person can paste into the reporting portal after checking it. The agent never files anything itself."""
    lines = ["DRAFT - check every line before you submit it", "", f"Date noted: {(when or datetime.now()):%d %b %Y, %H:%M}",
             "How it reached me: [SMS / WhatsApp / email / call / social media]", "Number, ID or address it came from: [fill in]",
             "Money lost: [amount, or none]    Transaction ID: [if any]", "", "What it said:", report.text.strip()[:1500] or "[describe it]", "",
             "Why it looks like fraud:"]
    lines += [f"- {e.finding}" + (f' Words used: "{e.quote}"' if e.quote and e.tool == "read_message" else "") for e in report.evidence if e.level != "info"]
    if report.links:
        lines += ["", "Links (do not open):"] + ["- " + u.replace("http", "hxxp").replace(".", "[.]") for u in report.links]
    return "\n".join(lines)
