"""Train an explainable URL-character Naive Bayes model from the UCI CSV zip.
Never opens or resolves any URL in the dataset.
"""
import csv
import hashlib
import io
import json
import math
import re
import zipfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data" / "phiusiil.zip"
MODEL = ROOT / "data" / "url_model.json"
METRICS = ROOT / "data" / "training_metrics.json"
MAX_VOCAB = 18000
MIN_DOC_FREQUENCY = 10
ALPHA = 0.5


def grams(value):
    value = "^" + value.lower()[:4096] + "$"
    for size in range(2, 6):
        for start in range(max(0, len(value) - size + 1)):
            yield value[start:start + size]


def domain_group(url, domain):
    candidate = url if "://" in url else "https://" + url
    try:
        host = urlsplit(candidate).hostname or domain
    except ValueError:
        host = domain
    host = (host or "unknown").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    labels = host.split(".")
    two_level_suffixes = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
                          "co.in", "firm.in", "net.in", "org.in", "gen.in", "ind.in", "com.br",
                          "com.cn", "net.cn", "org.cn", "co.jp", "ne.jp", "or.jp", "co.za"}
    suffix = ".".join(labels[-2:]) if len(labels) >= 2 else host
    keep = 3 if suffix in two_level_suffixes else 2
    return ".".join(labels[-keep:]) if len(labels) >= keep else host


def load_rows():
    if not DATA.exists():
        raise SystemExit(f"Missing {DATA.name}. See README for the public UCI download.")
    unique = {}
    conflicted = set()
    with zipfile.ZipFile(DATA) as archive:
        csv_name = next(name for name in archive.namelist() if name.lower().endswith(".csv"))
        with io.TextIOWrapper(archive.open(csv_name), encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            for row in reader:
                url = (row.get("URL") or "").strip()
                label = str(row.get("label", "")).strip()
                if not url or label not in {"0", "1"}:
                    continue
                if url in unique and unique[url][1] != label:
                    conflicted.add(url)
                else:
                    unique[url] = (url, label, row.get("Domain", ""))
    for url in conflicted:
        unique.pop(url, None)
    return list(unique.values()), len(conflicted)


def split_rows(rows):
    train, test = [], []
    for row in rows:
        group = domain_group(row[0], row[2])
        bucket = int(hashlib.sha256(group.encode("utf-8")).hexdigest()[:8], 16) % 5
        (test if bucket == 0 else train).append(row)
    return train, test


def main():
    rows, conflicts = load_rows()
    train, test = split_rows(rows)
    if not train or not test:
        raise SystemExit("Domain split did not produce train and test rows.")
    train_counts = [Counter(), Counter()]
    class_docs = [0, 0]
    docfreq = Counter()
    print(f"Rows: {len(rows):,}; train: {len(train):,}; test: {len(test):,}; conflicting URLs removed: {conflicts}")
    for index, (url, label, _domain) in enumerate(train, 1):
        cls = 1 if label == "0" else 0  # model class 1 means phishing; source label 0 means phishing
        counts = Counter(grams(url))
        class_docs[cls] += 1
        train_counts[cls].update(counts)
        docfreq.update(counts.keys())
        if index % 50000 == 0:
            print(f"Counted {index:,} training URLs")
    vocab = {gram for gram, count in docfreq.most_common() if count >= MIN_DOC_FREQUENCY}
    vocab = set(sorted(vocab, key=lambda gram: docfreq[gram], reverse=True)[:MAX_VOCAB])
    total = [sum(train_counts[c][g] for g in vocab) for c in range(2)]
    denom = [total[c] + ALPHA * len(vocab) for c in range(2)]
    prior = math.log((class_docs[1] + 1) / (class_docs[0] + 1))
    weights = {}
    for gram in vocab:
        p = (train_counts[1][gram] + ALPHA) / denom[1]
        b = (train_counts[0][gram] + ALPHA) / denom[0]
        weights[gram] = math.log(p / b)
    model = {"type":"multinomial-character-naive-bayes", "model_version":1,
             "threshold":0.0, "log_prior_odds":prior, "weights":weights,
             "feature_note":"Character n-grams (2–5) from URL text only; model score is uncalibrated."}
    MODEL.write_text(json.dumps(model, separators=(",", ":")), encoding="utf-8")

    tp = fp = tn = fn = 0
    for index, (url, label, _domain) in enumerate(test, 1):
        actual = label == "0"
        score = prior + sum(weights.get(g, 0.0) for g in grams(url))
        predicted = score >= 0
        if predicted and actual: tp += 1
        elif predicted: fp += 1
        elif actual: fn += 1
        else: tn += 1
        if index % 20000 == 0:
            print(f"Scored {index:,} held-out URLs")
    n = tp + fp + tn + fn
    accuracy = (tp + tn) / n if n else 0
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    specificity = tn / (tn + fp) if tn + fp else 0
    metrics = {"dataset":"UCI PhiUSIIL Phishing URL (Website), URL text only",
               "dataset_url":"https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
               "dataset_license":"CC BY 4.0", "source_rows_after_dedup":len(rows),
               "train_rows":len(train), "test_rows":n, "split":"80/20 by registrable-domain approximation (SHA-256 bucket); no grouped domain appears in both sets",
               "label_mapping":"UCI 0=phishing, 1=legitimate", "model":f"Multinomial character n-gram Naive Bayes, n=2..5, min document frequency {MIN_DOC_FREQUENCY}, max vocabulary 18,000, Laplace alpha 0.5",
               "threshold":"log phishing odds >= 0", "tp_phishing":tp, "fp_phishing":fp, "tn_legitimate":tn, "fn_phishing":fn,
               "accuracy":accuracy, "precision_phishing":precision, "recall_phishing":recall,
               "specificity_legitimate":specificity, "conflicting_urls_removed":conflicts,
               "caveat":"Held-out result on this dataset only; URL-only model, not live reputation. Scores can shift on new data and are not a safety guarantee."}
    METRICS.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps({k:metrics[k] for k in ("test_rows","tp_phishing","fp_phishing","tn_legitimate","fn_phishing","accuracy","precision_phishing","recall_phishing","specificity_legitimate")}, indent=2))
    print(f"Saved model: {MODEL}")
    print(f"Saved metrics: {METRICS}")


if __name__ == "__main__":
    main()
