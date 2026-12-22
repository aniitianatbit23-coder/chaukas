"""Undo the tricks scammers use to hide words from filters. A disguise is itself a clue: honest senders have no need."""
from __future__ import annotations

import re
import unicodedata

# Cyrillic, Greek and other letters that look like Latin ones.
_LOOKALIKES = str.maketrans(dict(zip(
    "аеорсухіјѕһԁԛԝɡӏՕօοαρνικτυΑΒΕΖΗΙΚΜΝΟΡΤΥΧАВЕКМНОРСТХІЈЅҮϲɑıⅼ",
    "aeopcyxijshdqwgiOooapvikTuABEZHIKMNOPTYXABEKMHOPCTXIJSYcail")))
_HIDDEN = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufe00-\ufe0f\ufeff]")
_LEET = str.maketrans("013457@$!", "oieastasi")
_SPACED = re.compile(r"\b(?:[A-Za-z][ .\-_*]){2,}[A-Za-z]\b")
_WORD = re.compile(r"[^\s]+")


def _unleet(word: str) -> str:
    """acc0unt -> account, but leave 2FA, Rs500, COVID19, links and pure numbers alone."""
    core = word.strip(".,;:!?()[]\"'")
    letters, odd = sum(c.isalpha() for c in core), sum(c in "013457@$!" for c in core)
    inside = re.search(r"[A-Za-z][013457@$!]+[A-Za-z]", core)
    if "@" in core and core.index("@") > 2:  # name@bank is a payment address, p@y is a disguise
        inside = None
    if inside and letters >= 2 and odd <= letters / 2 and not core.isupper() and not re.search(r"[/:]|\.\w|@\w+\.", core) and not re.search(r"\d{3}", core):
        return word.replace(core, core.translate(_LEET))
    return word


def undisguise(text: str) -> tuple[str, list[str]]:
    """Return readable text and the list of tricks that were found."""
    tricks = []
    clean = _HIDDEN.sub("", text)
    if len(re.findall(r"[A-Za-z][\u200b\u200c\u200d\u2060\u00ad\ufeff]+[A-Za-z]", text)) >= 1:
        tricks.append("invisible characters inside words")
    wide = unicodedata.normalize("NFKC", clean)
    if sum(a != b for a, b in zip(clean, wide)) >= 4 and re.search("[\U0001d400-\U0001d7ff\uff21-\uff5a]", clean):
        tricks.append("fancy letters instead of normal ones")
    words = []
    mixed = 0
    for w in _WORD.findall(wide):
        latin, swapped = re.search("[A-Za-z]", w), w.translate(_LOOKALIKES)
        if swapped != w and (latin or swapped.isascii()) and not re.search("[\u0400-\u04ff\u0370-\u03ff]", swapped):
            mixed += bool(latin)
            w = swapped
        words.append(w)
    if mixed:
        tricks.append("look-alike letters from other alphabets")
    out, leet = [], 0
    for w in words:
        plain = _unleet(w)
        leet += plain != w
        out.append(plain)
    if leet:
        tricks.append("numbers or symbols in place of letters")
    joined = " ".join(out)

    def close(m):
        letters = re.sub(r"[ .\-_*]", "", m.group())
        abbreviation = "." in m.group() and letters.isupper()  # U.S.A.
        return m.group() if len(letters) < 3 or abbreviation else letters
    fixed = _SPACED.sub(close, joined)
    if fixed != joined:
        tricks.append("words split into single letters")
    return fixed, tricks


def near(a: str, b: str) -> bool:
    """One edit apart: a letter added, dropped, changed, or swapped with its neighbour."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    return a[i + 1:] == b[i + 1:] or a[i + 1:] == b[i:] or a[i:] == b[i + 1:] or (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])


def spelling_index(words: list[str]) -> dict[str, list[str]]:
    """Look-up table for typo repair: every word is filed under itself with one letter removed."""
    index: dict[str, list[str]] = {}
    for w in words:
        if len(w) >= 5 and w.isalpha():
            for key in {w} | {w[:i] + w[i + 1:] for i in range(len(w))}:
                index.setdefault(key, []).append(w)
    return index


def repair_typos(text: str, known: set[str], index: dict[str, list[str]]) -> str:
    """Give misspelt words their usual spelling: 'verfiy your acconut' -> 'verify your account'."""
    def fix(m):
        w = m.group()
        low = w.lower()
        if len(low) < 5 or low in known:
            return w
        for key in [low] + [low[:i] + low[i + 1:] for i in range(len(low))]:
            for candidate in index.get(key, ()):  # words are filed from most to least common
                if near(low, candidate):
                    return candidate
        return w
    return re.sub(r"(?<![\w/@.:-])[A-Za-z]+(?![\w/@:]|\.\w)", fix, text)
