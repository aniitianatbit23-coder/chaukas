"""Collect the public datasets and split them. Nothing downloaded here is committed to the repository.

Scam emails are split by time: the models learn from mail up to 2025 and are tested on mail from 2026.
"""
from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import everyday  # noqa: E402

from chaukas import mail  # noqa: E402
from chaukas.links import find_links, parts  # noqa: E402

DATA = ROOT / "data"
RAW = "https://raw.githubusercontent.com/"
REPOS = {"phishing_pot": "rf-peixoto/phishing_pot", "spam_assassin": "stdlib-js/datasets-spam-assassin", "enron": "MWiechmann/enron_spam_data",
         "bank_sms": "sarim2000/pennywiseai-tracker", "phishing_database": "Phishing-Database/Phishing.Database"}
FILES = {"sms.tsv": RAW + "justmarkham/pycon-2016-tutorial/master/data/sms.tsv",
         "openphish.txt": RAW + "openphish/public_feed/refs/heads/main/feed.txt",
         "url_legit.json": RAW + "ebubekirbbr/pdd/master/input/data_legitimate_36400.json",
         "url_phish.json": RAW + "ebubekirbbr/pdd/master/input/data_phishing_37175.json",
         "urls_faizann.csv": RAW + "faizann24/Using-machine-learning-to-detect-malicious-URLs/master/data/data.csv"}
# Honest links come from curated link lists. The test lists are different from the training lists.
LISTS_TRAIN = ["avelino/awesome-go", "academic/awesome-datascience", "josephmisiti/awesome-machine-learning", "sorrycc/awesome-javascript",
               "vinta/awesome-python", "sindresorhus/awesome", "sindresorhus/awesome-nodejs", "rshipp/awesome-malware-analysis",
               "jaywcjlove/awesome-mac", "akullpp/awesome-java", "fffaraz/awesome-cpp", "veggiemonk/awesome-docker",
               "LisaDziuba/Marketing-for-Engineers", "cjbarber/ToolsOfTheTrade", "goabstract/Awesome-Design-Tools", "alebcay/awesome-shell",
               "wsvincent/awesome-django", "prakhar1989/awesome-courses", "ossu/computer-science", "KrishMunot/awesome-startup", "mezod/awesome-indie",
               "sdmg15/Best-websites-a-programmer-should-visit", "iCHAIT/awesome-macOS", "matteocrippa/awesome-swift", "n0shake/Public-APIs"]
LISTS_TEST = ["public-apis/public-apis", "ripienaar/free-for-dev", "awesome-selfhosted/awesome-selfhosted", "trimstray/the-book-of-secret-knowledge"]
ENGLISH = set("the to and you your of for is in this that with on we have are be it from as our will if not please or can by an at me my".split())


def download():
    DATA.mkdir(exist_ok=True)
    for name, repo in REPOS.items():
        if not (DATA / name).exists():
            subprocess.run(["git", "clone", "-q", "--depth", "1", f"https://github.com/{repo}.git", str(DATA / name)], check=True)
    for name, url in FILES.items():
        if not (DATA / name).exists():
            subprocess.run(["curl", "-sfL", "-o", str(DATA / name), url], check=True)
    (DATA / "lists").mkdir(exist_ok=True)
    for repo in LISTS_TRAIN + LISTS_TEST:
        out = DATA / "lists" / (repo.replace("/", "_") + ".md")
        for path in ("main/README.md", "master/README.md", "main/readme.md", "master/readme.md"):
            if out.exists() or subprocess.run(["curl", "-sfL", "-o", str(out), f"{RAW}{repo}/{path}"]).returncode == 0:
                break


_LITERAL = re.compile(r'"""(.*?)"""|"((?:[^"\\\n]|\\.){40,900})"', re.S)
_MONEY_WORDS = re.compile(r"\b(Rs|INR|OTP|A/c|account|card|bank|bill|UPI|credited|debited|due|transaction)\b|₹", re.I)


def bank_sms() -> list[tuple[str, str]]:
    """(message, split) pairs: SMS samples in the unit tests of an open-source bank SMS parser. Split by test file, which
    means by bank, so the test messages come from banks that the model never saw."""
    out = []
    for f in sorted((DATA / "bank_sms").glob("**/*Test*.kt")):
        fold = zlib.crc32(f.name.encode()) % 10
        split = "train" if fold < 6 else "val" if fold < 7 else "test"
        for m in _LITERAL.finditer(f.read_text(errors="replace")):
            t = re.sub(r"\s+", " ", (m.group(1) or m.group(2)).replace("\\n", " ").replace('\\"', '"')).strip()
            if len(t.split()) >= 7 and re.search(r"\d", t) and _MONEY_WORDS.search(t) and not re.search(r"[{$]|\(\?|\\b|should|Parser", t):
                out.append((t, split))
    return out


def is_english(text: str) -> bool:
    words = re.findall(r"[a-z]+", text.lower())[:300]
    return len(words) >= 5 and sum(w in ENGLISH for w in words) / len(words) > 0.18


def dedupe(df: pd.DataFrame) -> pd.DataFrame:
    """Campaigns send the same mail thousands of times. Keep one copy per template, so none is in two splits."""
    key = df.text.str.lower().str.replace(r"https?://\S+|\S+@\S+|\d+|[^a-z ]", " ", regex=True).str.split().str[:25].str.join(" ")
    return df[~key.duplicated()].reset_index(drop=True)


def messages() -> pd.DataFrame:
    cache = DATA / "messages.pkl"
    if cache.exists():
        return pd.read_pickle(cache)
    rows = []
    for f in sorted((DATA / "phishing_pot/email").glob("*.eml")):
        m = mail.parse(f.read_bytes())
        text = re.sub(r"phishing(?:@pot)?", " ", m["subject"] + "\n" + m["text"])  # the address of the trap mailbox
        rows.append(("phishing_pot", 1, text, m["year"], m["links"][:8], [e.tag for e in mail.check_sender(m)]))
    for f in sorted((DATA / "spam_assassin/data").glob("*ham*/*.txt")):
        m = mail.parse(f.read_bytes())
        rows.append(("spam_assassin", 0, m["subject"] + "\n" + m["text"], 2002, m["links"][:8], []))
    with zipfile.ZipFile(DATA / "enron/enron_spam_data.zip") as z:
        enron = pd.read_csv(io.BytesIO(z.read(z.namelist()[0])))
    enron = enron[enron["Spam/Ham"] == "ham"].sample(9000, random_state=0)
    for s, t in zip(enron.Subject.fillna(""), enron.Message.fillna("")):
        text = f"{s}\n{t}"
        rows.append(("enron", 0, text, 2001, find_links(text)[:8], []))
    for label, text in csv.reader(open(DATA / "sms.tsv", encoding="utf-8"), delimiter="\t", quoting=csv.QUOTE_NONE):
        rows.append(("sms", int(label == "spam"), text, 2011, find_links(text), []))
    fixed = {}
    for text, split in bank_sms():
        rows.append(("bank_sms", 0, text, 2026, find_links(text), []))
        fixed[text] = split
    for text, label in everyday.generate():
        rows.append(("everyday", label, text, 2026, find_links(text), []))
    df = pd.DataFrame(rows, columns=["source", "scam", "text", "year", "links", "mail_tags"])
    df = df[df.text.str.len() > 20]
    df = dedupe(df[df.source.isin(["sms", "bank_sms", "everyday"]) | df.text.map(is_english)])
    rng = np.random.default_rng(0)
    u = rng.random(len(df))
    df["split"] = np.where(u < 0.65, "train", np.where(u < 0.8, "val", "test"))
    pot = df.source == "phishing_pot"
    new = pot & (df.year == 2026)
    df.loc[new, "split"] = "test"
    df.loc[pot & ~new, "split"] = np.where(u[pot & ~new] < 0.8, "train", "val")
    bank = df.source == "bank_sms"
    df.loc[bank, "split"] = df[bank].text.map(fixed)
    df.loc[df.source == "everyday", "split"] = "train"
    df = df[~(pot & df.year.isna())].reset_index(drop=True)
    df.to_pickle(cache)
    return df


def list_links(repos: list[str]) -> list[str]:
    out = set()
    for repo in repos:
        out.update(re.findall(r"\]\((https?://[^\s)]+)\)", (DATA / "lists" / (repo.replace("/", "_") + ".md")).read_text(encoding="utf-8")))
    return sorted(u for u in out if parts(u)["host"] and "shields.io" not in u)


def links() -> pd.DataFrame:
    """Links with a split by host. The test set is what is live today: the OpenPhish feed against unseen link lists.

    Old datasets alone are not enough. A model trained only on phishing from 2017 scored an AUC of 0.58 on today's links,
    so most phishing links here come from Phishing.Database, which is updated every hour.
    """
    rng, rows = np.random.default_rng(0), []

    def capped(urls, scam, split, per_site):
        seen: dict[str, int] = {}
        for u in rng.permutation(np.array(urls, dtype=object)):
            site = parts(u)["site"]
            seen[site] = seen.get(site, 0) + 1
            if seen[site] <= per_site:
                rows.append((u, scam, split))

    live = (DATA / "phishing_database/phishing-links-ACTIVE/phishing-links-ACTIVE1.txt").read_text(errors="replace").split()
    capped(live, 1, "train", 400)
    capped(list_links(LISTS_TRAIN), 0, "train", 60)
    old = pd.read_csv(DATA / "urls_faizann.csv", on_bad_lines="skip").dropna().drop_duplicates("url")
    capped(old[old.label == "good"].url.sample(40_000, random_state=0), 0, "train", 20)
    capped(json.load(open(DATA / "url_legit.json")), 0, "train", 20)
    capped(json.load(open(DATA / "url_phish.json"))[::6], 1, "train", 20)
    capped(list_links(LISTS_TEST), 0, "test", 3)
    rows += [(u, 1, "test") for u in open(DATA / "openphish.txt").read().split()]
    df = pd.DataFrame(rows, columns=["url", "scam", "split"])
    df["host"] = [parts(u)["host"] for u in df.url]
    known = set(df[df.split == "train"].host)
    df = df[(df.split == "train") | ~df.host.isin(known)]  # test only on hosts never seen in training
    df = df[df.host.str.contains(r"\.")].drop_duplicates("url").reset_index(drop=True)
    hosts = df.host.unique()
    val = set(rng.choice(hosts, len(hosts) // 10, replace=False))
    df.loc[(df.split == "train") & df.host.isin(val), "split"] = "val"
    return df


if __name__ == "__main__":
    download()
    m, u = messages(), links()
    print(m.groupby(["split", "source", "scam"]).size())
    print(u.groupby(["split", "scam"]).size())
