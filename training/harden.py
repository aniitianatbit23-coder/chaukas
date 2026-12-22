"""Self-play. The attacker looks for holes, the detector retrains on them, and the judge is calibrated again.

Writes the final weights and results/hardening.json. Uses training and validation data only.
"""
from __future__ import annotations

import json

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression

from data import ROOT, messages
from train import fit_text
from chaukas import judge, models
from chaukas.asks import find_asks
from chaukas.attacker import SEEN, TRICKS, Attacker
from chaukas.evidence import Evidence
from chaukas.links import check_link, find_links

ROUNDS, PER_ROUND = 2, 500
HONEST_VERIFY, HONEST_SCAM = 0.05, 0.005  # at most 5% of honest validation messages get "verify", 0.5% get "scam"


def gather(texts, links, bundle):
    """Same evidence the agent would collect, computed in bulk."""
    risks = models.text_risk(list(texts), bundle)
    flat = sorted({u for ls in links for u in ls})
    lr = dict(zip(flat, models.link_risk(flat, bundle)))
    rows = []
    for t, ls, r in zip(texts, links, risks):
        clean, tricks = models.readable(t, bundle)
        ev = find_asks(clean) + ([Evidence("read_message", "disguised", "strong", "disguise")] if tricks else [])
        worst = None
        for u in ls:
            found = check_link(u, lr[u])
            ev += found
            if not any(e.tag == "link:official" for e in found):
                worst = max(worst or 0.0, lr[u])
        rows.append((float(r), worst, ev))
    return rows


def calibrate(va, bundle) -> dict:
    rows = gather(va.text, va.links, bundle)
    X = np.stack([judge.inputs(*r) for r in rows])
    lr = LogisticRegression(C=1.0, class_weight="balanced", max_iter=1000).fit(X, va.scam)
    s = {"weights": [round(max(0.0, float(w)), 4) for w in lr.coef_[0]], "bias": round(float(lr.intercept_[0]), 4), "inputs": list(judge.INPUTS)}
    honest = np.array([judge.risk(x, s) for x in X])[va.scam.to_numpy() == 0]
    s["verify_at"], s["scam_at"] = (round(float(np.quantile(honest, 1 - q)), 4) for q in (HONEST_VERIFY, HONEST_SCAM))
    return s


def exposure(bundle, settings, links):
    """The single number an attacker can see. It is below verify_at exactly when the verdict is "no red flags"."""
    def score(text):
        t, l, ev = gather([text], [links], bundle)[0]
        v = judge.decide(t, l, ev, settings)
        line = settings["verify_at"]
        return min(v.risk, line - 1e-6) if v.label == judge.CLEAR else max(v.risk, line + 1e-6)
    return score


def main():
    m = messages()
    tr, va = m[m.split == "train"], m[m.split == "val"]
    bundle = models.load()
    joblib.dump(bundle, ROOT / "data/before_hardening.joblib", compress=3)
    settings = calibrate(va, bundle)
    json.dump(settings, open(ROOT / "data/before_hardening.json", "w"))
    texts, labels, sources, log = list(tr.text), list(tr.scam), list(tr.source), []
    rng = np.random.default_rng(1)
    for r in range(ROUNDS):
        attacker, holes = Attacker(SEEN, tries=20, seed=r), 0
        for row in tr[tr.scam == 1].sample(PER_ROUND, random_state=r).itertuples():
            out = attacker.attack(row.text[:2000], exposure(bundle, settings, row.links[:3]), settings["verify_at"])
            holes += out["got_through"]
            if out["tricks"]:
                texts.append(out["message"]); labels.append(1); sources.append(row.source)  # noqa: E702
        # Honest people make typos and use soft words too, so disguised honest messages go in as well.
        for row in tr[tr.scam == 0].sample(PER_ROUND, random_state=r).itertuples():
            texts.append(TRICKS[str(rng.choice(["softer words", "numbers for letters", "friendly padding"]))](row.text[:2000], rng)); labels.append(0); sources.append(row.source)  # noqa: E702
        bundle = {**bundle, "text": fit_text(texts, labels, sources, 3.0)}
        settings = calibrate(va, bundle)
        log.append({"round": r + 1, "attacks": PER_ROUND, "got_through": int(holes), "loopholes": attacker.loopholes()})
        print(log[-1], settings, flush=True)
    joblib.dump(bundle, models.WEIGHTS / "models.joblib", compress=3)
    json.dump(settings, open(models.WEIGHTS / "judge.json", "w"), indent=1)
    json.dump(log, open(ROOT / "results/hardening.json", "w"), indent=1)


if __name__ == "__main__":
    main()
