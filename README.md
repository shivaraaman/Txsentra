# Txsentra

**Drift-aware, explainable temporal graph learning for Ethereum phishing detection
with an on-chain risk oracle.**

Master thesis (DSN5098), Integrated M.Tech in Artificial Intelligence,
VIT Bhopal University. Supervisor: Dr. S. Devaraju.

Txsentra scores an Ethereum account for phishing risk from its **first 30 days**
of transfers, explains the score, and publishes it to a Solidity registry that
any wallet or contract can read.

## Why this project exists

Published Ethereum phishing detectors report F1 above 0.9, but the public
datasets they use leak the label through time: every normal account was created
before mid-2017, while phishing accounts keep appearing through 2022. A model
given **only the account's creation date** scores F1 0.998 on that data. Compare
accounts from the same period and honest models fall to F1 0.63.

Txsentra addresses four gaps:

| Gap | Response |
|---|---|
| Time leaks the label | A time-matched dataset: both classes born in the same months, plus a shortcut test |
| Models are trained once | ADWIN drift detection with experience replay |
| No explanation for a flag | SHAP and graph explainers, with a fidelity test |
| Results stay off-chain | Scores published to a `RiskRegistry` contract on Sepolia |

## Layout

```
txsentra/
├── 01_collect_dataset.ipynb        build the time-matched dataset (Etherscan API)
├── 02_features_and_baselines.ipynb features, shortcut tests, time splits, baselines
├── txsentra_collect.py             collection module (written by notebook 01)
├── txsentra_train.py               features, splits, models, drift, explanations
├── docs/                           notebook PDF exports
└── txsentra/data/                  dataset and API cache (not in git, see below)
```

`txsentra/data/` is **not committed**. It is rebuilt by notebook 01 and the API
cache alone is 67,777 files. Three small files from it are tracked because they
document the dataset: `DATA_CARD.md`, `labels_sources.json` and
`baseline_results.json`, plus the figures in `figs/`.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install pandas numpy pyarrow requests matplotlib scikit-learn xgboost ipykernel tabulate
```

Use Python 3.12 or newer (every package used has a 3.14 build). numpy, xgboost and shap now require 3.12+.

Copy `.env.example` to `.env` and paste a free Etherscan key
(etherscan.io → API Keys). `.env` is gitignored; never commit a key.

## Running

Set `DEMO_MODE = True` in both notebooks first. That rehearses the whole
pipeline on a synthetic chain in about a minute, with no API key.

Then set `DEMO_MODE = False`:

1. **Notebook 01** collects the dataset. It uses about two days of the free
   API budget (90,000 calls/day, reset 05:30 IST). Every response is cached, so
   a stopped run resumes where it left off.
2. **Notebook 02** builds 32 behaviour features, runs the shortcut tests, splits
   by birth month and trains the baselines.

Restart the kernel and Run All rather than running cells one at a time: stale
outputs from a previous run are easy to mistake for a fresh one.

## Dataset

14,410 accounts (2,882 phishing, 11,528 normal) across 64 birth months,
June 2017 to August 2023, built from four public label lists (Forta/Etherscan
phish-hack tags, MyEtherWallet darklist, ScamSniffer, eltontay). Normal accounts
are senders of nonce-0 transactions sampled from random blocks, so both classes
are born in the same months.

Scope rule: an account must have sent at least one transaction. Normal accounts
satisfy this by construction, and about 11% of phishing accounts are
receive-only, so keeping them would hand the model a shortcut unrelated to
phishing behaviour.

See `txsentra/data/DATA_CARD.md` for counts, sources and known limits.

## Status

| Phase | Work | State |
|---|---|---|
| 1 | Time-matched dataset, feature baselines | In progress |
| 2 | Temporal graph model, drift detection, explanations | Planned |
| 3 | RiskRegistry on Sepolia, Rust oracle and API | Planned |
| 4 | Evaluation, website, thesis, paper | Planned |

Baselines on the newest test months (2022-04 to 2023-08), one seed:
Random Forest PR-AUC 0.698, XGBoost 0.681, Gradient Boosting 0.662. The
date-only shortcut test gives ROC-AUC 0.531, close to chance, which is the
result we want. These numbers predate the sent-transaction filter and will be
restated after the rerun.

## Limitations

Labels come from community reports and some may be wrong; some accounts counted
as normal may be unreported phishers. Scope is externally owned accounts on
Ethereum mainnet only. The 1:4 phishing ratio is far above the real rate, so
PR-AUC here is not directly comparable to a live deployment. Scores are
advisory and are not financial or legal advice.

## Attribution

Transaction data from the Etherscan API. Powered by Etherscan.io APIs.
