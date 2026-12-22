"""Judge a link from its address alone. Nothing is ever opened, so checking a dangerous link is safe."""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from urllib.parse import unquote, urlsplit

import numpy as np

from .evidence import Evidence
from .normalize import _LOOKALIKES, near

FIND = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]}]+|\b(?:[a-z0-9-]+\.)+(?:com|in|net|org|info|xyz|top|online|site|shop|club|live|app|dev|icu|vip|cc|me|ly|io|co|link|click|bank|gov|edu|store|buzz|life|world|pro|ru|cn|tk|ml|ga|cf|gq)\b(?:/[^\s<>\"')\]}]*)?", re.I)

# Brand -> the domains it really uses. Used to spot addresses that only pretend to be the brand.
BRANDS = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com"], "hdfcbank": ["hdfcbank.com", "hdfc.bank.in", "hdfcbank.net"], "icicibank": ["icicibank.com", "icici.bank.in"],
    "hdfc": ["hdfcbank.com", "hdfc.bank.in", "hdfc.com", "hdfcbank.net"],
    "icici": ["icicibank.com", "icici.bank.in"], "axisbank": ["axisbank.com", "axis.bank.in"], "kotak": ["kotak.com", "kotak.bank.in"],
    "paytm": ["paytm.com", "paytm.in"], "phonepe": ["phonepe.com"], "npci": ["npci.org.in"], "uidai": ["uidai.gov.in"],
    "aadhaar": ["uidai.gov.in"], "incometax": ["incometax.gov.in", "incometaxindia.gov.in"], "indiapost": ["indiapost.gov.in"],
    "irctc": ["irctc.co.in", "irctc.com"], "flipkart": ["flipkart.com", "fkrt.it"], "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com", "amzn.in", "amzn.to", "aboutamazon.com"],
    "paypal": ["paypal.com", "paypal.me"], "netflix": ["netflix.com"], "microsoft": ["microsoft.com", "live.com", "office.com", "microsoftonline.com"],
    "office365": ["office.com", "microsoft.com"], "apple": ["apple.com", "icloud.com"], "icloud": ["icloud.com", "apple.com"],
    "google": ["google.com", "google.co.in", "googleapis.com", "withgoogle.com", "googleblog.com", "googlesource.com", "google.dev"], "facebook": ["facebook.com", "fb.com"], "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net"], "telegram": ["telegram.org", "telegram.me"], "linkedin": ["linkedin.com"],
    "fedex": ["fedex.com"], "dhl": ["dhl.com", "dhl.de"], "usps": ["usps.com"], "metamask": ["metamask.io"],
    "coinbase": ["coinbase.com"], "binance": ["binance.com"], "roblox": ["roblox.com"], "steamcommunity": ["steamcommunity.com"],
    "wellsfargo": ["wellsfargo.com"], "bradesco": ["bradesco.com.br"], "trezor": ["trezor.io"], "ledger": ["ledger.com"],
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "t.ly", "shorturl.at", "s.id", "rebrand.ly", "tiny.cc", "v.gd", "qrco.de"}
FREE_HOSTS = ("vercel.app", "pages.dev", "netlify.app", "web.app", "firebaseapp.com", "github.io", "blogspot.com", "weebly.com", "wixsite.com", "wixstudio.com", "webflow.io",
              "azurefd.net", "windows.net", "workers.dev", "r2.dev", "backblazeb2.com", "gitbook.io", "glitch.me", "herokuapp.com", "framer.app", "framer.website", "square.site",
              "godaddysites.com", "myshopify.com", "duckdns.org", "ngrok.io", "ngrok-free.app", "surge.sh", "onrender.com", "replit.app", "lovable.app", "ghost.io", "typedream.app", "wordpress.com", "000webhostapp.com", "mybluehost.me", "sites.google.com", "docs.google.com", "forms.gle")
_TWO_PART = {"co.in", "gov.in", "org.in", "net.in", "ac.in", "nic.in", "bank.in", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.br", "com.au", "com.mx", "com.ar", "co.jp", "co.za", "com.tr", "com.cn", "com.sg", "com.my", "co.id", "co.nz", "com.co", "com.pe", "com.mw"}
LURE = re.compile(r"login|log-in|signin|verif|secur|account|update|kyc|wallet|bank|confirm|password|support|refund|claim|reward|bonus|gift|unlock|suspend|invoice|payment|webscr|auth|recover|airdrop|redeliver|customs|parcel", re.I)


def find_links(text: str) -> list[str]:
    out = []
    for m in FIND.finditer(text):
        link = m.group().rstrip(".,;:!?")
        if (m.start() == 0 or text[m.start() - 1] != "@") and link not in out:
            out.append(link)
    return out


@lru_cache(20_000)
def parts(url: str) -> dict:
    raw = url.strip()
    try:
        s = urlsplit(raw if "://" in raw else "http://" + raw)
        host = (s.hostname or "").lower().strip(".")
    except ValueError:
        s, host = None, ""
    try:
        ip = bool(ipaddress.ip_address(host))
    except ValueError:
        ip = False
    labels = host.split(".")
    n = 3 if ".".join(labels[-2:]) in _TWO_PART else 2
    site = host if ip else ".".join(labels[-n:])
    path = unquote((s.path or "") + ("?" + s.query if s.query else "")) if s else ""
    return {"host": host, "site": site, "sub": host[:-len(site) - 1] if host != site else "", "name": site.split(".")[0],
            "path": path, "ip": ip, "user": bool(s and "@" in s.netloc), "suffix": site.split(".", 1)[-1]}


def _skeleton(s: str) -> str:
    try:
        s = ".".join(x.encode().decode("idna") if x.startswith("xn--") else x for x in s.split("."))
    except (UnicodeError, ValueError):
        pass
    s = s.translate(_LOOKALIKES).lower().replace("rn", "m").replace("vv", "w")
    return s.translate(str.maketrans("013457", "oieast"))


def pretends_to_be(url: str) -> str | None:
    """Name of the brand this address imitates, or None."""
    p = parts(url)
    if any(p["host"] == d or p["host"].endswith("." + d) for ds in BRANDS.values() for d in ds):
        return None
    words = [w for w in re.split(r"[.\-_0-9]", p["host"]) if w] + re.split(r"[.\-_]", _skeleton(p["host"]))
    for brand in BRANDS:
        if brand in words or (len(brand) >= 6 and brand in _skeleton(p["host"]).replace("-", "")):
            return brand
        if len(brand) >= 6 and any(near(w, brand) for w in words):
            return brand
    return None


FEATURES = ("length", "host_length", "sub_labels", "hyphens", "digits_in_host", "digit_share", "path_depth", "query", "lures", "lures_in_host",
            "ip", "userinfo", "shortener", "free_host", "punycode", "imitates_brand", "entropy", "longest_label", "vowel_share", "odd_suffix")


def features(url: str) -> np.ndarray:
    p = parts(url)
    host, path, whole = p["host"], p["path"], p["host"] + p["path"]
    counts = np.array([host.count(c) for c in set(host)]) / max(len(host), 1)
    letters = [c for c in host if c.isalpha()]
    return np.array([
        len(whole), len(host), p["sub"].count(".") + bool(p["sub"]), host.count("-"), sum(c.isdigit() for c in host),
        sum(c.isdigit() for c in whole) / max(len(whole), 1), path.count("/"), path.count("=") + path.count("&"),
        len(LURE.findall(whole)), len(LURE.findall(host)), p["ip"], p["user"], p["site"] in SHORTENERS,
        host.endswith(FREE_HOSTS), "xn--" in host, pretends_to_be(url) is not None, float(-(counts * np.log2(counts + 1e-12)).sum()),
        max((len(x) for x in host.split(".")), default=0), sum(c in "aeiou" for c in letters) / max(len(letters), 1),
        p["suffix"] not in ("com", "org", "net", "in", "co.in", "gov.in", "edu", "co.uk", "io", "dev", "ac.in", "bank.in")], dtype=np.float32)


def check_link(url: str, risk: float | None = None) -> list[Evidence]:
    """Facts about one link, plus the learned risk score if a model is loaded."""
    p, out = parts(url), []
    brand = pretends_to_be(url)
    add = lambda finding, level, tag: out.append(Evidence("check_link", finding, level, tag, url[:160]))  # noqa: E731
    if brand:
        add(f"Uses the name '{brand}' but the address belongs to {p['site']}, not to {BRANDS[brand][0]}.", "proof", "link:lookalike")
    if p["user"]:
        add("Hides the real address after an @ sign.", "strong", "link:userinfo")
    if p["ip"]:
        add("Points to a bare number instead of a name.", "strong", "link:ip")
    if p["path"].lower().split("?")[0].endswith((".apk", ".exe", ".scr", ".msi", ".bat")):
        add("Downloads a program instead of opening a page.", "proof", "link:program")
    if p["site"] in SHORTENERS:
        add("A short link hides where it goes.", "weak", "link:short")
    if risk is not None and not brand:
        if risk >= 0.9:
            add(f"The address looks like known phishing links (risk {risk:.0%}).", "strong", "link:model")
        elif risk >= 0.6:
            add(f"The address has some traits of phishing links (risk {risk:.0%}).", "weak", "link:model")
    if any(p["host"] == d or p["host"].endswith("." + d) for ds in BRANDS.values() for d in ds) or p["host"].endswith((".gov.in", ".nic.in")):
        out = [e for e in out if e.tag != "link:model"]
        add(f"{p['host']} is a real address of the organisation.", "info", "link:official")
    return out
