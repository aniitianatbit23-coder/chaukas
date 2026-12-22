"""Read an email file: who really sent it, and does every link go where its text says?"""
from __future__ import annotations

import html
import re
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from email.utils import parseaddr, parsedate_to_datetime

from .evidence import Evidence
from .links import BRANDS, find_links, parts

_DROP = re.compile(r"(?is)<(script|style|head|title)\b.*?</\1>|<!--.*?-->")
_ANCHOR = re.compile(r"(?is)<a\b[^>]*?href\s*=\s*[\"']?([^\"'\s>]+)[^>]*>(.*?)</a>")


def _text(value) -> str:
    try:
        return str(make_header(decode_header(value or "")))
    except (UnicodeError, LookupError, ValueError):
        return str(value or "")


def strip_html(page: str) -> str:
    page = re.sub(r"(?i)<br\s*/?>|</(p|div|tr|li|h\d)>", "\n", _DROP.sub(" ", page))
    return html.unescape(re.sub(r"<[^>]+>", " ", page))


def parse(raw: bytes) -> dict:
    m = message_from_bytes(raw, policy=policy.compat32)
    plain, page = [], []
    for part in m.walk():
        kind = part.get_content_type()
        if part.is_multipart() or kind not in ("text/plain", "text/html"):
            continue
        data = part.get_payload(decode=True) or b""
        try:
            body = data.decode(part.get_content_charset() or "utf-8", "replace")
        except LookupError:
            body = data.decode("utf-8", "replace")
        (plain if kind == "text/plain" else page).append(body)
    page = "\n".join(page)
    text = strip_html(page) if page else "\n".join(plain)
    if len(text.strip()) < 40 and plain:
        text = "\n".join(plain)
    anchors = [(h, re.sub(r"\s+", " ", strip_html(t)).strip()) for h, t in _ANCHOR.findall(page) if h.lower().startswith(("http", "www"))]
    name, address = parseaddr(_text(m.get("From")))
    try:
        year = parsedate_to_datetime(m.get("Date")).year
    except (TypeError, ValueError, AttributeError):
        year = None
    results = " ".join(_text(v) for k, v in m.items() if k.lower() in ("authentication-results", "arc-authentication-results", "received-spf"))
    auth = {k: (re.search(k + r"\s*=\s*(\w+)", results, re.I) or [None, None])[1] for k in ("spf", "dkim", "dmarc")}
    return {"subject": re.sub(r"\s+", " ", _text(m.get("Subject"))).strip(), "text": re.sub(r"[ \t\r\f\v]+", " ", re.sub(r"\n\s*\n+", "\n", text)).strip(),
            "from_name": name, "from": address.lower(), "reply_to": parseaddr(_text(m.get("Reply-To")))[1].lower(), "auth": auth,
            "links": list(dict.fromkeys([h for h, _ in anchors] or find_links(text))), "anchors": anchors, "year": year}


def check_sender(mail: dict) -> list[Evidence]:
    out = []
    add = lambda finding, level, tag, quote="": out.append(Evidence("check_sender", finding, level, tag, quote[:160]))  # noqa: E731
    domain = mail["from"].rsplit("@", 1)[-1]
    site = parts(domain)["site"] if domain else ""
    name = re.sub(r"[^a-z]", "", mail["from_name"].lower())
    for brand, real in BRANDS.items():
        if len(brand) >= 5 and brand in name and not any(domain == d or domain.endswith("." + d) for d in real):
            add(f"The sender calls itself '{mail['from_name']}' but writes from {domain or 'no address'}.", "proof", "mail:fake_name", mail["from"])
            break
    failed = [k.upper() for k in ("spf", "dkim", "dmarc") if (mail["auth"].get(k) or "").lower() in ("fail", "softfail")]
    if failed:
        add(f"The sender's address could not be confirmed ({', '.join(failed)} failed).", "strong" if "DMARC" in failed or len(failed) > 1 else "weak", "mail:auth_fail")
    elif (mail["auth"].get("dmarc") or "").lower() == "pass":
        add(f"The mail really comes from {site}. That proves the address, not good intentions.", "info", "mail:auth_pass")
    if mail["reply_to"] and parts(mail["reply_to"].rsplit("@", 1)[-1])["site"] != site:
        add("Your reply would go to a different address than the sender's.", "weak", "mail:reply_to", mail["reply_to"])
    for href, shown in mail["anchors"]:
        seen = find_links(shown)
        if seen and " " not in shown and parts(seen[0])["site"] != parts(href)["site"]:
            add(f"A link shows {parts(seen[0])['site']} but opens {parts(href)['site']}.", "strong", "mail:link_mismatch", href)
            break
    return out
