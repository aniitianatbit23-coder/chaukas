"""What does the message want you to DO? This is the part a scam cannot hide, however real it looks or sounds.

Patterns cover English, Hindi and Hinglish. A sentence that warns ("never share your OTP") is not an ask, so each match
is checked for a negation before it counts.
"""
from __future__ import annotations

import re

from .evidence import Evidence

PIB = "https://pib.gov.in/PressReleasePage.aspx?PRID=2020570"
NPCI = "https://npci.org.in/what-we-do/upi/upi-safety-shield"
RBI = "https://website.rbi.org.in/web/rbi/rbi-kehta-hai/fraud-through-upi-qr"

SECRET = r"(?:otp|one[- ]?time (?:password|passcode|code)|(?:upi |atm |card )?pin|cvv|m-?pin|password|passcode|verification code|security code|seed phrase|recovery phrase|private key)"
GIVE = r"(?:share|send|tell|give|provide|forward|reply(?: with)?|read (?:me|out)|submit|bata(?:o|iye|ye|do|na|en)?|bhej(?:o|iye|do|e|en|na)?|de(?:\s?do|ejiye|dijiye))"
MONEY = r"(?:rs\.?|inr|₹|rupees|\$|£|€|usd|btc|usdt)\s?[\d,.]+|[\d,.]+\s?(?:rs|rupees|rupaye|lakhs?|crores?|dollars|euros|pounds|usd|btc|usdt)\b"
POLICE = r"(?:cbi|police|customs?|narcotics|ncb|enforcement directorate|\bed\b|income tax|trai|telecom department|supreme court|high court|cyber ?crime|crime branch|interpol|fbi|irs|judge|magistrate)"

# tag: (level, finding, official source, patterns)
RULES: dict[str, tuple[str, str, str, list[str]]] = {
    "ask:secret": ("proof", "Asks you to hand over an OTP, PIN or password. No real bank or company does this.", NPCI, [
        rf"\b{GIVE}\b[^.!?\n]{{0,50}}\b{SECRET}\b",
        rf"\b{SECRET}\b[^.!?\n]{{0,30}}\b(?:share karo|share kar(?:e|en|ein|do|dijiye)|bata\w*|bhej\w*|send (?:me|it|to|kar\w*)|forward (?:it|to))\b",
        r"(?:ओटीपी|पिन|पासवर्ड)[^।\n]{0,40}(?:बता|भेज|शेयर|दे दो|दीजिए)"]),
    "ask:pin_to_receive": ("proof", "Says you must enter a PIN or scan a QR code to RECEIVE money. Both only ever send money out.", NPCI, [
        r"\b(?:scan|enter|type|dal\w*|dabay\w*|put)\b[^.!?\n]{0,50}\b(?:qr|upi pin|pin|code)\b[^.!?\n]{0,60}\b(?:receive|get|claim|credit\w*|refund|cashback|paise (?:milenge|aayenge|aa jayenge)|money back)\b",
        r"\b(?:receive|claim|get)\b[^.!?\n]{0,50}\b(?:money|payment|refund|cashback|amount|prize)\b[^.!?\n]{0,50}\b(?:scan|enter)\b[^.!?\n]{0,30}\b(?:qr|pin|code)\b"]),
    "ask:remote_app": ("proof", "Asks you to install an app that lets a stranger see or control your phone.", RBI, [
        r"\b(?:any ?desk|team ?viewer|quick ?support|rust ?desk|air ?droid|screen ?shar\w+ app)\b",
        r"\b(?:download|install)\b[^.!?\n]{0,40}\bapk\b|\.apk\b"]),
    "claim:digital_arrest": ("proof", "Claims an arrest or investigation by phone or video call. Indian agencies do not arrest on video calls.", PIB, [
        r"\bdigital(?:ly)? arrest\w*\b|डिजिटल अरेस्ट",
        rf"\b{POLICE}\b[^\n]{{0,160}}\b(?:video call|skype|whatsapp call|stay on (?:the )?(?:call|line)|do not (?:disconnect|hang up|cut)|keep your camera on)\b",
        rf"\b(?:video call|skype)\b[^\n]{{0,160}}\b{POLICE}\b[^\n]{{0,120}}\b(?:arrest|warrant|case|fir)\b"]),
    "ask:pay_to_release": ("strong", "Asks for a payment first, before you can get money, a job, a parcel or a prize.", "", [
        r"\b(?:pay|deposit|transfer|send)\b[^.!?\n]{0,70}\b(?:registration|processing|clearance|release|customs?|verification|security|refundable|activation|handling|delivery|redelivery|joining|training)\b[^.!?\n]{0,25}\b(?:fees?|charges?|deposit|amount|duty|kit)\b",
        r"\b(?:registration|processing|clearance|release|customs?|security|refundable|activation|joining|redelivery)\b[^.!?\n]{0,15}\b(?:fees?|charges?|deposit|duty)\b[^.!?\n]{0,60}(?:" + MONEY + r"|\bpay\b|\bdeposit\b|\btransfer\b)",
        r"\b(?:gift ?cards?|itunes card|google play card)\b[^.!?\n]{0,60}\b(?:buy|send|code|purchase|scratch)\b|\b(?:buy|purchase|send)\b[^.!?\n]{0,40}\bgift ?cards?\b"]),
    "claim:easy_money": ("strong", "Promises guaranteed profit, a prize you did not enter for, or pay for trivial tasks.", "", [
        r"\b(?:guaranteed|assured|risk[- ]?free|fixed|daily|double|100%)\b[^.!?\n]{0,25}\b(?:returns?|profits?|income|money|earning|gains?)\b",
        r"\b(?:you (?:have|'ve) (?:won|been selected|been chosen)|winner|lottery|lucky draw|jackpot|inheritance|unclaimed (?:funds?|prize)|next of kin)\b",
        r"\b(?:earn|kama\w*|make)\b[^.!?\n]{0,30}(?:" + MONEY + r")[^.!?\n]{0,30}\b(?:daily|per day|per hour|a day|roz|din|week|from home|liking|ghar)\b",
        r"\b(?:like|subscribe|review|rate)\b[^.!?\n]{0,50}\b(?:youtube|videos?|hotels?|google maps?)\b[^.!?\n]{0,50}\b(?:earn|paid|pay|salary|income)\b"]),
    "claim:account_threat": ("weak", "Threatens to block or suspend something unless you act.", "", [
        r"\b(?:account|card|sim|kyc|number|service|connection|electricity|power|wallet|subscription|netbanking|mailbox|email)\b[^.!?\n]{0,60}\b(?:suspend\w*|block\w*|deactivat\w*|disconnect\w*|terminat\w*|clos(?:e|ed|ure)|expir\w*|restrict\w*|limited|locked|band ho|cut)\b",
        r"\b(?:suspend|block|deactivate|disconnect|lock)\w*\b[^.!?\n]{0,50}\b(?:account|card|sim|service|connection|electricity|wallet|mailbox)\b",
        r"(?:खाता|कार्ड|सिम|बिजली)[^।\n]{0,40}(?:बंद|ब्लॉक|कट)"]),
    "pressure:urgent": ("weak", "Pushes you to act fast.", "", [
        r"\b(?:urgent(?:ly)?|immediate(?:ly)?|act now|right now|within (?:the next )?\d+ (?:minutes?|mins?|hours?|hrs?)|last (?:chance|warning)|final (?:notice|warning|reminder)|expires? (?:today|tonight|soon)|asap|turant|abhi|jaldi|today only|tonight|aaj (?:hi|raat)|before midnight)\b|तुरंत|अभी"]),
    "pressure:secrecy": ("strong", "Tells you to keep it secret, which stops anyone from warning you.", "", [
        r"\b(?:do not|don'?t|never)\b[^.!?\n]{0,20}\b(?:tell|inform|discuss|mention|disclose)\b[^.!?\n]{0,40}\b(?:anyone|anybody|family|bank|police|friends|parents|others|staff)\b",
        r"\b(?:keep (?:this|it) (?:secret|confidential|between us|private)|\w+ ko (?:mat|na) bata\w*)\b"]),
    "claim:known_person": ("strong", "Claims to be someone you know, on a new number, and needs money.", "", [
        r"\b(?:my|this is my) (?:new|temporary) (?:number|phone)\b[^\n]{0,200}\b(?:money|pay|send|transfer|urgent|help|loan|bill)\b",
        r"\b(?:hi|hello|hey) (?:mum|mom|dad|papa|maa|beta)\b[^\n]{0,200}\b(?:lost|broke\w*|new number|accident|hospital|money|send)\b",
        r"\b(?:phone|mobile)\b[^\n]{0,15}\b(?:kho|gum|toot|tut|kharab|chori)\b[^\n]{0,160}\b(?:bhej\w*|paise|paisa|rs|rupa\w+|transfer)\b",
        r"\b(?:lost|broke|dropped) my phone\b[^\n]{0,160}\b(?:money|pay|send|transfer)\b"]),
    "ask:move_chat": ("weak", "Wants to move you to WhatsApp, Telegram or a private group.", "", [
        r"\b(?:join|contact|message|add|text|msg|dm|click)\b[^.!?\n]{0,40}\b(?:whats ?app|telegram|signal|t\.me|wa\.me)\b|\b(?:t\.me|wa\.me|chat\.whatsapp\.com)/"]),
    "ask:click_to_fix": ("weak", "Asks you to click or call to fix a problem.", "", [
        r"\b(?:click|tap|visit|log ?in|sign ?in|verify|update|confirm|validate|complete|renew)\b[^.!?\n]{0,60}\b(?:here|link|below|account|kyc|details|identity|information|payment|pan|aadhaar|aadhar|mailbox|password|http\S*|www\S*)\b"]),
    "ask:send_money": ("weak", "Asks for money.", "", [
        r"\b(?:send|transfer|pay|deposit|bhej\w*|wire)\b[^.!?\n]{0,40}(?:" + MONEY + r")", r"\b(?:upi id|wallet address)\b[^.!?\n]{0,30}\S+"]),
}
# Scams reword endlessly, but they are built from two parts: a REQUEST and a PRETEXT. Finding one of each catches wording
# that no single pattern above foresaw.
REQUESTS = {
    "money": r"\b(?:send|transfer|pay|deposit|settle|return|gpay|top up|top-up|advance|wire|lend|bhej\w*|daal (?:do|dijiye|de)|dal do|must be paid|needs? to be paid|is needed|required)\b|(?:भेज|जमा)",
    "code": r"\b(?:(?:six|four|6|4|3|three)[- ]?digits?|card number|cvv|expiry|atm pin|24 words|12 words|recovery words|code (?:we|i|that) \w+|the code)\b[^.!?\n]{0,80}\b(?:tell|send|reply|share|fill|type|enter|submit|bata\w*|daal\w*|bhej\w*|with)\b|"
            r"\b(?:tell|send|reply|share|fill|type|enter|typing|submit|bata\w*|daal\w*|bhej\w*)\b[^.!?\n]{0,60}\b(?:(?:six|four|6|4|3|three)[- ]?digits?|card number|cvv|atm pin|\d+ words|code (?:we|i|that)\b)",
    "pin": r"\b(?:scan|qr)\b[^\n]{0,80}\bpin\b|\bpin\b[^\n]{0,80}\b(?:scan|qr)\b",
    "isolation": r"\b(?:do not|don'?t|must not)\b[^.!?\n]{0,30}\b(?:leave|call|speak|talk|tell|hang up|disconnect)\b|\b(?:remain|stay)\b[^.!?\n]{0,20}\b(?:on|in)\b",
    "contact": r"\b(?:call|speak|talk|contact|ring)\b[^.!?\n]{0,40}(?:\d{4,}|officer|agent|lawyer|executive)",
}
PRETEXTS = {
    "an official": rf"\b(?:{POLICE}|custody|warrant|court|fir|raid|aadhaar misuse|money laundering|seized|rbi|penalty)\b",
    "a family emergency": r"\b(?:(?:your|aapka|aapki) (?:son|daughter|child|brother|sister|father|mother|bhai|beta|beti)|hospital|operation|accident|friend'?s (?:mobile|phone|number)|bharti|emergency|bail)\b",
    "a job, loan or prize": r"\b(?:hiring|no interview|without interview|offer letter|data entry|work (?:from home|\d+ minutes)|tasks?|loan|sanctioned|prize|draw|lottery|picked|scheme|registration|compensation|cashback)\b",
    "recovering lost money": r"\b(?:recover (?:the|your) money|fraud victims?|money you lost)\b",
    "a romance": r"\b(?:i love you|marry you|my love|darling|sweetheart)\b",
    "a mistaken payment": r"\b(?:by mistake|wrong(?:ly)? (?:sent|payment|transfer\w*)|galti se)\b",
    "a buyer or refund": r"\b(?:olx|army|refund|interested in your|cashback)\b",
    "a service being cut": r"\b(?:will be (?:cut|blocked|closed|stopped|cancelled|deleted|erased)|band ho|cut at|will stop)\b",
    "bank staff": r"\b(?:bank manager|from (?:your|the) bank|bank se|chip card|card department)\b",
}
_PAIRS = {k: re.compile(v, re.I) for k, v in {**REQUESTS, **PRETEXTS}.items()}
_AMOUNT = re.compile(MONEY + r"|\b\d{1,3}(?:,\d{2,3})+\b|\b\d{4,6}\b|\b\d+% of\b", re.I)


# The last line of defence. Even with a brand-new story, money, codes and control are what a scammer needs in the end.
_AMT = r"(?:(?:rs\.?|inr|₹|\$|usd|usdt)\s?)?\d[\d,.]*\s?(?:k|lakhs?|lacs?|crores?|rs|rupees|rupaye|usdt|usd|dollars)?\b"
_VERB = (r"(?:send|transfer|pay|deposit|upi|gpay|lend|wire|put in|invest|begin with|start with|arrange|advance|token|top[- ]?up|donate|clear|settle|"
         r"cost(?:s)?|only|bhej\w*|daal\w*|dal\w*|jama|de do|dijiye|dena|chahiye)")
_PLAIN_ASKS = [
    ("ask:money", "It asks for money. Whoever it seems to be, check with them in another way before you pay.",
     re.compile(rf"\b{_VERB}\b[^.!?\n]{{0,45}}{_AMT}|{_AMT}[^.!?\n]{{0,45}}\b{_VERB}\b|\bmove your (?:savings|money|funds)\b|भेज दो|जमा कर", re.I)),
    ("ask:code", "It asks for a code, a login or card details. Keep these to yourself.",
     re.compile(r"\b(?:read|tell|give|send|share|bol|bata|need|reply with)\w*\b[^.!?\n]{0,40}\b(?:the number|jo number|number (?:that|jo)|username|login|code|card number)\b|\bnumber\b[^.!?\n]{0,25}\b(?:bol (?:do|dijiye|dena)|bata\w*)\b", re.I)),
    ("ask:control", "It wants to control what you do: stay, stay silent, or let someone into your device.",
     re.compile(r"\b(?:let|allow)\b[^.!?\n]{0,40}\bconnect\b|\bcamera on\b|\b(?:baat|phone) mat\b|\btell no one\b|\bdo not (?:switch|turn) (?:it )?off\b|\bapprov\w* (?:the|this) request\b", re.I)),
]
# Bills and receipts also name amounts. They point to an official channel, or report something already done.
_ROUTINE = re.compile(r"\b(?:(?<!be )(?:debited|credited|deducted)|spent|has been (?:paid|processed|received|credited|cleared|cancelled)|was (?:paid|processed|deducted|sent|approved|cancelled|picked)|"
                      r"paid by|receipt|avl|available balance|balance|statement|total due|due (?:date|on|by|is)|delivery person|at the counter|any branch|official (?:app|website)|"
                      r"(?:your|the) \w+ app\b|portal|ref(?:und)? (?:of|for|no)|plan will renew|sip of|premium of|processed)", re.I)


def find_plain_asks(text: str) -> list[Evidence]:
    """Any request for money, codes or control, whatever the story. Short messages only: long mail names amounts all the time."""
    if len(text.split()) > 90 or _ROUTINE.search(text):
        return []
    out = []
    for tag, finding, pattern in _PLAIN_ASKS:
        m = next((m for m in pattern.finditer(text) if tag == "ask:control" or not _negated(text, m.start(), m.end())), None)
        if m and (tag != "ask:money" or re.search(r"\d{3}|\dk\b|lakh|savings|भेज|जमा", m.group(), re.I)):
            out.append(Evidence("read_message", finding, "strong", tag, m.group().strip()[:160]))
    return out


def find_combination(text: str) -> list[Evidence]:
    """A request for money, a code or silence, together with a classic cover story."""
    def hit(kind):
        return next((m for m in _PAIRS[kind].finditer(text) if kind == "isolation" or not _negated(text, m.start(), m.end())), None)
    asks = {k: hit(k) for k in REQUESTS}
    if asks["money"] and not _AMOUNT.search(text):
        asks["money"] = None
    asks = {k: m for k, m in asks.items() if m}
    # In a long email the two parts must stand close together, or the match means nothing.
    near = lambda m: any(abs(m.start() - a.start()) < 300 for a in asks.values())  # noqa: E731
    story = next(((k, m) for k in PRETEXTS for m in _PAIRS[k].finditer(text) if near(m)), None)
    out = []
    if asks.get("pin"):
        out.append(Evidence("read_message", "Wants a QR scan together with your PIN. That always sends money out.", "proof", "ask:pin_to_receive", asks["pin"].group()[:160], NPCI))
    if asks and story and ("money" in asks or "code" in asks or len(asks) >= 2 or story[0] == "a service being cut"
                          or ("isolation" in asks and story[0] == "an official")):
        what = {"money": "money", "code": "a code or card details", "pin": "your PIN", "isolation": "silence or obedience", "contact": "a call to an unknown person"}
        kind = next(k for k in ("code", "money", "pin", "isolation", "contact") if k in asks)
        out.append(Evidence("read_message", f"Asks for {what[kind]} using a classic cover story ({story[0]}).", "strong", "combo:" + kind,
                            f"{asks[kind].group().strip()} ... {story[1].group().strip()}"[:160]))
    return out


_COMPILED = {tag: [re.compile(p, re.I) for p in rule[3]] for tag, rule in RULES.items()}
_NEGATION = re.compile(
    r"\b(?:never|do not|don'?t|not to|please do not|avoid|beware|kabhi (?:na|mat|bhi)|mat|na karein|won'?t|will not|"
    r"will never|does not|doesn'?t|no one|nobody|refrain|without|isn'?t|not)\b|न करें|नहीं|कभी|मत|\sन\s", re.I)
# A pattern that starts with "do not" must not be cancelled by its own words.
_NO_NEGATION_CHECK = {"pressure:secrecy", "claim:digital_arrest", "pressure:urgent", "claim:known_person"}


def _negated(text: str, start: int, end: int) -> bool:
    """'Never share your OTP' is advice. Look for a negation earlier in the same sentence, or right after the match."""
    begin = max(text.rfind(ch, 0, start) for ch in ".!?\n।") + 1
    after = re.match(r"[^.!?\n।]{0,25}", text[end:]).group()
    return bool(_NEGATION.search(text[begin:end]) or re.search(r"\b(?:to|with) (?:anyone|anybody)\b|न करें|नहीं|^\W*\w{0,8}\W*\bmat\b", after, re.I))


def find_asks(text: str) -> list[Evidence]:
    found, otp_advice = [], re.search(r"\b(?:is|code|otp)\b[^\n]{0,80}\b(?:do not|don't|never)\b[^.\n]{0,15}\b(?:disclose|share|tell)\b", text, re.I)
    for tag, (level, finding, source, _) in RULES.items():
        for pattern in _COMPILED[tag]:
            hit = next((m for m in pattern.finditer(text)
                        if tag in _NO_NEGATION_CHECK or not _negated(text, m.start(), m.end())), None)
            if hit and not (tag == "pressure:secrecy" and otp_advice):  # "do not disclose this OTP to anyone" protects you
                found.append(Evidence("read_message", finding, level, tag, hit.group().strip()[:160], source))
                break
    have = {e.tag for e in found}
    found += [e for e in find_combination(text) if e.tag not in have]
    if not any(e.level in ("strong", "proof") for e in found):
        found += find_plain_asks(text)
    return found
