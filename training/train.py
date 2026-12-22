"""Train the text and link models. Everything runs on a laptop CPU in a few minutes."""
from __future__ import annotations

import json
import sys
from collections import Counter

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import make_pipeline, make_union

from data import ROOT, links, messages
from chaukas import models  # noqa: E402
from chaukas.links import features  # noqa: E402
from chaukas.normalize import spelling_index  # noqa: E402


ARTEFACTS = {"enron", "com", "url", "lt", "gt", "subject", "http", "www", "ect", "cc"}  # traces of how datasets were stored


def shared_words(texts, sources, min_df=3) -> set[str]:
    """Words that occur in at least two datasets. Names and jargon from one dataset (Enron staff) would be shortcuts."""
    counts: dict[str, dict[str, int]] = {}
    for t, s in zip(texts, sources):
        for w in set(t.split()):
            c = counts.setdefault(w, {})
            c[s] = c.get(s, 0) + 1
    return {w for w, c in counts.items() if sum(n >= min_df for n in c.values()) >= 2} - ARTEFACTS


def fit_text(texts, y, sources, C=3.0):
    texts = [models.clean(t) for t in texts]
    keep = shared_words(texts, sources)
    texts = [" ".join(w for w in t.split() if w in keep) for t in texts]
    return make_pipeline(make_union(
        TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=40_000, sublinear_tf=True, dtype=np.float32),
        TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=5, max_features=60_000, sublinear_tf=True, dtype=np.float32)),
        LogisticRegression(C=C, max_iter=1000, class_weight="balanced")).fit(texts, y)


def fit_links(df):
    X = np.stack([features(u) for u in df.url])
    trees = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.08, l2_regularization=1.0, class_weight="balanced", random_state=0).fit(X, df.scam)
    chars = make_pipeline(TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=10, max_features=80_000, sublinear_tf=True, dtype=np.float32),
                          LogisticRegression(C=3, max_iter=1000, class_weight="balanced")).fit([models.link_text(u) for u in df.url], df.scam)
    return trees, chars


def main():
    m, u = messages(), links()
    tr, va = m[m.split == "train"], m[m.split == "val"]
    scores = {}
    for C in (0.3, 1.0, 3.0, 10.0):
        p = fit_text(tr.text, tr.scam, tr.source, C).predict_proba([models.clean(t) for t in va.text])[:, 1]
        scores[C] = round(float(roc_auc_score(va.scam, p)), 5)
        print("text C", C, scores[C], flush=True)
    text = fit_text(tr.text, tr.scam, tr.source, max(scores, key=scores.get))
    # How well does wording transfer to a kind of message the model has never seen? Leave SMS out, then test on it.
    mail_only, sms = tr[tr.source != "sms"], m[(m.source == "sms") & (m.split == "test")]
    p = fit_text(mail_only.text, mail_only.scam, mail_only.source, 3.0).predict_proba([models.clean(t) for t in sms.text])[:, 1]
    transfer = round(float(roc_auc_score(sms.scam, p)), 4)
    print("trained on email only, tested on SMS:", transfer, flush=True)
    trees, chars = fit_links(u[u.split == "train"])
    lv = u[u.split == "val"]
    link_auc = round(float(roc_auc_score(lv.scam, models.link_risk(list(lv.url), {"link_trees": trees, "link_chars": chars}))), 4)
    print("links, validation AUC:", link_auc, flush=True)
    # Words for typo repair: anything seen in five or more training messages, most common first.
    counts = Counter(w for t in tr.text for w in set(models.clean(t).split()))
    words = [w for w, c in counts.most_common() if c >= 5]
    joblib.dump({"known_words": {w for w, c in counts.items() if c >= 2}, "spelling": spelling_index(words), "text": text, "link_trees": trees, "link_chars": chars}, models.WEIGHTS / "models.joblib", compress=3)
    json.dump({"text_C_val_auc": scores, "email_to_sms_auc": transfer, "link_val_auc": link_auc}, open(ROOT / "results/training.json", "w"), indent=1)


if __name__ == "__main__":
    main()
