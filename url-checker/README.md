# URL Safety Checker

A local, defensive URL review tool. It analyzes the text the user enters and optionally makes a limited HEAD request to check availability. It does not collect credentials or send the checked URL to a third-party reputation service.

## Run it

1. Install Node.js if it is not already installed.
2. Double-click `run.bat`, or from this folder run `node server.js`.
3. Open `http://127.0.0.1:8765` in your browser.
4. Press Ctrl+C in the terminal to stop the local server.

No external packages are required. The server listens only on your own computer.

## Model and evaluation

The included `data/url_model.json` is trained by `train_model.py` from the UCI PhiUSIIL CSV archive in `data/phiusiil.zip`. Run `train_model.bat` to reproduce it; it uses Python's standard library only. Then restart `run.bat` to load the newly generated model. The app displays the model's phishing-like pattern result alongside the heuristic and availability result.

`data/training_metrics.json` contains the measured held-out accuracy, phishing precision/recall, specificity, and confusion counts. The split is by an approximate registrable-domain group to reduce same-domain leakage. The dataset includes webpage-derived fields, but training intentionally uses only its URL string and label. These results describe this dataset and split, not live detection quality or a guarantee about any URL.

Latest recorded held-out result: **99.74% accuracy**, **99.97% phishing precision**, **99.41% phishing recall** on 46,056 test URLs. Confusion counts: 19,257 phishing correctly flagged, 5 legitimate URLs incorrectly flagged, 26,680 legitimate correctly recognized, and 114 phishing URLs missed. High benchmark scores do not mean the model can identify new threats reliably; an unfamiliar legitimate URL may receive a phishing-like model score.

## What it checks

- URL structure and hostname parsing
- Direct IP-address hosts, user-info tricks, punycode, unusually long hostnames, suspicious words in the hostname, and URL shortener hosts
- The included examples use reserved `.invalid` domains and are for training only

The initial build is a transparent heuristic, **not a trained machine-learning model** and not a live threat-feed lookup. The optional availability check sends a HEAD request directly to the public host, follows at most three redirects, and blocks private/reserved destinations. HTTP 404 means the host responded but the requested path was not found; DNS failure means the hostname did not resolve at check time. Timeouts, access-denied responses, and server errors are inconclusive. A result of “No obvious warning signs found” is not a safety guarantee.

## Planned training data

The model's initial public data source is [UCI PhiUSIIL Phishing URL (Website)](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), 235,795 labeled records, CC BY 4.0. It labels 0 as phishing and 1 as legitimate. For a future live-reputation layer, verified phishing reports from [PhishTank](https://phishtank.org/developer_info.php), malware URLs from [URLhaus](https://urlhaus.abuse.ch/api/) under a separate label, and a curated benign set informed by [Tranco](https://tranco-list.eu/) could be used. A popular-domain list is not proof that every page is benign. Track source, timestamp, label, and terms for every record; deduplicate and split evaluation data by domain and time. The sample file `data/examples.json` contains only harmless reserved domains, not live malicious links.

## Safe next steps for real services

Before adding live feeds or model training, confirm the source terms and credentials, define retention/privacy rules, then add tests for URL parsing, false positives, stale feeds, and model evaluation. Do not deploy the local availability checker as a public service without additional hardening, monitoring, and abuse controls.
