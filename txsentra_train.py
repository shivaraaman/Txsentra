"""Txsentra features, time-aware splits and baseline models.

Every feature uses only an account's first 30 days; no feature uses calendar time.
Splits follow birth month, and an account is used for training only once its
30-day window has closed before the next period starts (no look-ahead).

Changes in this version
-----------------------
1. drop_never_sent()      - removes the receive-only shortcut (scope rule: an
                            account must have sent at least one transaction).
2. _prep()                - missing values are no longer filled with -1. A
                            "__missing" flag column is added and the fill value
                            is the TRAIN median, so "never sent" is no longer
                            confused with "sent instantly".
3. single_feature_tests() - extra shortcut tests (n_events only, uniq_senders
                            only) beside the birth-time one.
4. connectivity_check()   - how much the sampled accounts share counterparties;
                            decides whether a graph model can help.
5. models(seed) and evaluate_seeds() - 5-seed runs with mean and spread.
6. add_label_source()     - records which public list(s) flagged each phishing
                            account (column "sources", never used as a feature).
7. results_by_source()    - test results per label list, because the lists
                            change over time (ScamSniffer dominates 2022+).
"""
from __future__ import annotations

import json
import os

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

SEED = 42
SEEDS = (42, 7, 13, 2024, 99)


def load_table(path_no_ext: str) -> pd.DataFrame:
    """Reads what the collection notebook saved: Parquet on Colab, gzipped CSV elsewhere."""
    if os.path.exists(path_no_ext + ".parquet"):
        return pd.read_parquet(path_no_ext + ".parquet")
    return pd.read_csv(path_no_ext + ".csv.gz", dtype={"method_id": str, "token": str, "contract_created": str})


METHOD_IDS = {  # 4-byte function selectors that phishing operators use often
    "approve": "0x095ea7b3", "transferfrom": "0x23b872dd", "setapprovalforall": "0xa22cb465",
    "permit": "0xd505accf", "multicall": "0xac9650d8", "safetransferfrom": "0x42842e0e",
}

# --------------------------------------------------------------------------- features
def _account_features(a: str, g: pd.DataFrame) -> dict:
    g = g.sort_values("ts")
    eth = g[g.kind.isin(["tx", "internal"])]
    tok = g[g.kind == "erc20"]
    ein, eout = eth[eth.to == a], eth[eth["from"] == a]
    sent = g[(g.kind == "tx") & (g["from"] == a)]
    tin, tout = tok[tok.to == a], tok[tok["from"] == a]
    f = {
        "n_events": len(g),
        "n_tx_out": len(sent), "n_tx_in": int(((g.kind == "tx") & (g.to == a)).sum()),
        "n_internal": int((g.kind == "internal").sum()),
        "n_erc20_in": len(tin), "n_erc20_out": len(tout),
        "eth_in_sum": ein.amount.sum(), "eth_in_max": ein.amount.max() if len(ein) else 0.0,
        "eth_in_mean": ein.amount.mean() if len(ein) else 0.0,
        "eth_out_sum": eout.amount.sum(), "eth_out_max": eout.amount.max() if len(eout) else 0.0,
        "uniq_senders": pd.concat([ein["from"], tin["from"]]).nunique(),
        "uniq_receivers": pd.concat([eout.to, tout.to]).nunique(),
        "uniq_tokens": tok.token.nunique(),
        "frac_failed": sent.is_error.mean() if len(sent) else 0.0,
        "n_contract_calls": int((sent.method_id.str.len() >= 10).sum()),
        "uniq_methods": sent.method_id[sent.method_id.str.len() >= 10].nunique(),
        "n_contracts_created": int((g.contract_created.fillna("") != "").sum()),
    }
    f["out_in_ratio"] = f["eth_out_sum"] / (f["eth_in_sum"] + 1e-9)
    for name, mid in METHOD_IDS.items():
        f[f"n_{name}"] = int((sent.method_id == mid).sum())
    ts = g.ts.to_numpy()
    gaps_h = np.diff(ts) / 3600 if len(ts) > 1 else np.array([0.0])
    f.update({
        "span_h": (ts[-1] - ts[0]) / 3600, "active_days": len(np.unique(ts // 86400)),
        "mean_gap_h": gaps_h.mean(), "median_gap_h": float(np.median(gaps_h)), "min_gap_h": gaps_h.min(),
        "max_per_hour": int(pd.Series(ts // 3600).value_counts().max()),
    })
    t_in = pd.concat([ein.ts, tin.ts]).min()
    t_out = pd.concat([eout.ts, tout.ts])
    t_out = t_out[t_out >= t_in].min() if pd.notna(t_in) else np.nan
    f["first_in_to_out_h"] = (t_out - t_in) / 3600 if pd.notna(t_out) else np.nan
    return f


def build_features(accounts: pd.DataFrame, events: pd.DataFrame) -> pd.DataFrame:
    events = events.copy()
    for c in ("from", "to", "method_id", "token", "contract_created"):
        events[c] = events[c].fillna("").astype(str)
    rows = []
    for a, g in events.groupby("account", sort=False):
        rows.append({"address": a, **_account_features(a, g)})
    feats = pd.DataFrame(rows)
    out = accounts[["address", "label", "first_ts", "first_month", "available_at"]].merge(feats, on="address", how="inner")
    return out


# "sources" is bookkeeping (which list flagged the account), never a feature: using it would leak the label.
FEATURE_EXCLUDE = {"address", "label", "first_ts", "first_month", "available_at", "sources"}


def feature_cols(df: pd.DataFrame) -> list[str]:
    return [c for c in df.columns if c not in FEATURE_EXCLUDE]


# --------------------------------------------------------------- scope rule (new)
def drop_never_sent(df: pd.DataFrame, verbose: bool = True) -> pd.DataFrame:
    """Keep only accounts that sent at least one transaction, in BOTH classes.

    Normal accounts were sampled as nonce-0 senders, so every one of them has
    sent. About 11% of the phishing accounts are receive-only, which hands the
    model a free shortcut that has nothing to do with phishing behaviour. The
    scope of the study is therefore accounts that have sent at least once.
    """
    if verbose:
        share = (df.n_tx_out >= 1).groupby(df.label).mean().rename("share that sent")
        print(f"before filter: {len(df):,} accounts, {int(df.label.sum()):,} phishing")
        print(share.rename(index={0: "normal", 1: "phishing"}).round(3).to_string())
    out = df[df.n_tx_out >= 1].reset_index(drop=True)
    if verbose:
        print(f"after filter:  {len(out):,} accounts, {int(out.label.sum()):,} phishing "
              f"({out.label.mean():.1%} phishing)")
        print(f"removed: {len(df) - len(out):,} accounts "
              f"({int(df.label.sum() - out.label.sum()):,} phishing, "
              f"{int((1 - df.label).sum() - (1 - out.label).sum()):,} normal)")
    return out


# ------------------------------------------------------------- label source (new)
LABEL_LISTS = ("forta_etherscan_phish_hack", "eltontay_fraud_flag", "scamsniffer", "mew_darklist")


def add_label_source(df: pd.DataFrame, labels_csv: str) -> pd.DataFrame:
    """Add a "sources" column: which public list(s) flagged each phishing account.

    Normal accounts get "none". An account can be on several lists, joined with "|".
    This is for analysis only and is excluded from the features.
    """
    lab = pd.read_csv(labels_csv, usecols=["address", "sources"])
    lookup = dict(zip(lab.address.str.lower(), lab.sources))
    out = df.copy()
    out["sources"] = out.address.str.lower().map(lookup).fillna("none")
    out.loc[out.label == 0, "sources"] = "none"
    missing = int(((out.label == 1) & (out.sources == "none")).sum())
    if missing:
        print(f"warning: {missing} phishing accounts have no source in {labels_csv}")
    return out


def results_by_source(test: pd.DataFrame, p, lists=LABEL_LISTS, min_n: int = 10) -> pd.DataFrame:
    """For each label list: its test phishers against ALL test normals.

    ROC-AUC is used because it does not depend on how many phishers a list has,
    so lists of different sizes can be compared. PR-AUC would not be comparable.
    """
    p = np.asarray(p)
    is_normal = (test.label == 0).to_numpy()
    rows = []
    for s in lists:
        mask = ((test.label == 1) & test.sources.str.contains(s, regex=False)).to_numpy()
        n = int(mask.sum())
        row = {"list": s, "phishers in test": n}
        if n >= min_n:
            y = np.r_[np.ones(n), np.zeros(is_normal.sum())]
            row["ROC-AUC vs normals"] = roc_auc_score(y, np.r_[p[mask], p[is_normal]])
            row["median score"] = float(np.median(p[mask]))
        rows.append(row)
    rows.append({"list": "(normal accounts)", "phishers in test": 0,
                 "median score": float(np.median(p[is_normal]))})
    return pd.DataFrame(rows).set_index("list").round(3)


# --------------------------------------------------------------------------- splits
def time_split(df: pd.DataFrame, train_frac: float = 0.6, val_frac: float = 0.2):
    """Split by birth month; purge accounts whose 30-day window spills into the next period."""
    months = sorted(df.first_month.unique())
    n = len(months)
    i_val, i_test = int(round(n * train_frac)), int(round(n * (train_frac + val_frac)))
    val_m, test_m = months[i_val], months[i_test]
    val_start = pd.Timestamp(val_m + "-01", tz="UTC").timestamp()
    test_start = pd.Timestamp(test_m + "-01", tz="UTC").timestamp()
    train = df[(df.first_month < val_m) & (df.available_at < val_start)]
    val = df[(df.first_month >= val_m) & (df.first_month < test_m) & (df.available_at < test_start)]
    test = df[df.first_month >= test_m]
    info = {"train_months": f"{months[0]} to {months[i_val - 1]}", "val_months": f"{val_m} to {months[i_test - 1]}",
            "test_months": f"{test_m} to {months[-1]}",
            "sizes": {k: {"n": len(v), "phishing": int(v.label.sum())} for k, v in
                      {"train": train, "val": val, "test": test}.items()},
            "purged_for_lookahead": int(len(df) - len(train) - len(val) - len(test))}
    return train, val, test, info


def check_no_lookahead(train: pd.DataFrame, later: pd.DataFrame):
    later_start = pd.Timestamp(later.first_month.min() + "-01", tz="UTC").timestamp()
    assert (train.available_at < later_start).all(), "training rows see data from the evaluation period"


# --------------------------------------------------------------------------- models
def models(seed: int = SEED) -> dict:
    m = {
        "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000, class_weight="balanced")),
        "Random Forest": RandomForestClassifier(n_estimators=400, min_samples_leaf=2, class_weight="balanced", n_jobs=-1, random_state=seed),
        "Gradient Boosting (HGB)": HistGradientBoostingClassifier(class_weight="balanced", random_state=seed),
    }
    try:
        from xgboost import XGBClassifier
        m["XGBoost"] = XGBClassifier(n_estimators=400, max_depth=5, learning_rate=0.05, subsample=0.9,
                                     colsample_bytree=0.9, eval_metric="aucpr", random_state=seed, n_jobs=-1)
    except ImportError:
        pass
    return m


_TREE_MODELS = ("Gradient Boosting (HGB)", "XGBoost")


def _prep(X: pd.DataFrame, name: str, fill: pd.Series | None = None, nan_cols: tuple = ()) -> pd.DataFrame:
    """log1p the heavy-tailed counts and amounts, then handle missing values.

    Boosted trees take NaN natively. Logistic Regression and Random Forest cannot,
    and the old code filled NaN with -1. That put "never sent" (NaN) right next to
    "sent instantly" (about 0 hours), which are opposite behaviours. Instead we add
    a 0/1 flag column saying the value was missing, and fill with the TRAIN median,
    so the test set never influences the fill.
    """
    X = np.sign(X) * np.log1p(np.abs(X))
    if name in _TREE_MODELS:
        return X
    cols = [c for c in nan_cols if c in X.columns]
    base = X.fillna(fill) if fill is not None else X.fillna(X.median())
    base = base.fillna(0.0)
    if not cols:
        return base
    flags = X[cols].isna().astype(float).add_suffix("__missing")
    return pd.concat([base, flags], axis=1)


def _fill_from_train(train: pd.DataFrame, cols: list[str]):
    """Median (after log1p) and the list of columns that carry NaN, both from TRAIN only."""
    raw = train[cols].astype(float)
    logged = np.sign(raw) * np.log1p(np.abs(raw))
    return logged.median(), tuple(raw.columns[raw.isna().any()])


def recall_at_fpr(y_val, p_val, y, p, fpr=0.01):
    thr = np.quantile(p_val[y_val == 0], 1 - fpr) if (y_val == 0).any() else 0.5
    pred = p > thr
    return recall_score(y, pred, zero_division=0), precision_score(y, pred, zero_division=0)


def best_f1_threshold(y, p):
    grid = np.unique(np.quantile(p, np.linspace(0.01, 0.99, 99)))
    return max(grid, key=lambda t: f1_score(y, p >= t, zero_division=0)) if len(grid) else 0.5


def bootstrap_ci(y, p, fn=average_precision_score, n=300, seed=SEED):
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        if y[i].min() != y[i].max():
            vals.append(fn(y[i], p[i]))
    return float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))


def evaluate(train, val, test, cols, name, model, extra_weight=None):
    fill, nan_cols = _fill_from_train(train, cols)
    Xtr, Xva, Xte = (_prep(d[cols].astype(float), name, fill, nan_cols) for d in (train, val, test))
    ytr, yva, yte = train.label.to_numpy(), val.label.to_numpy(), test.label.to_numpy()
    if name == "XGBoost":
        model.set_params(scale_pos_weight=(ytr == 0).sum() / max(1, (ytr == 1).sum()))
    model.fit(Xtr, ytr)
    pva, pte = model.predict_proba(Xva)[:, 1], model.predict_proba(Xte)[:, 1]
    thr = best_f1_threshold(yva, pva)
    r1, p1 = recall_at_fpr(yva, pva, yte, pte)
    lo, hi = bootstrap_ci(yte, pte)
    return model, pte, {
        "PR-AUC": average_precision_score(yte, pte), "PR-AUC 95% CI": f"{lo:.3f}-{hi:.3f}",
        "ROC-AUC": roc_auc_score(yte, pte), "F1": f1_score(yte, pte >= thr, zero_division=0),
        "Precision": precision_score(yte, pte >= thr, zero_division=0), "Recall": recall_score(yte, pte >= thr),
        "Recall @1% FPR": r1, "Precision @1% FPR": p1,
    }


def evaluate_seeds(train, val, test, cols, seeds=SEEDS, verbose=True):
    """Run every baseline once per seed. Returns the per-run table and a mean/std summary.

    Logistic Regression is deterministic, so its spread is 0 by construction.
    """
    rows = []
    for s in seeds:
        if verbose:
            print(f"seed {s} ...")
        for name, model in models(s).items():
            _, _, r = evaluate(train, val, test, cols, name, model)
            rows.append({"model": name, "seed": s, **{k: v for k, v in r.items() if k != "PR-AUC 95% CI"}})
    runs = pd.DataFrame(rows)
    summary = (runs.groupby("model")[["PR-AUC", "ROC-AUC", "F1", "Recall @1% FPR"]]
               .agg(["mean", "std"]).round(3).sort_values(("PR-AUC", "mean"), ascending=False))
    return runs, summary


# ------------------------------------------------------------------ shortcut tests
def _single_feature_auc(df: pd.DataFrame, cols: list[str]) -> dict:
    tr, te = train_test_split(df, test_size=0.3, stratify=df.label, random_state=SEED)
    m = HistGradientBoostingClassifier(random_state=SEED).fit(tr[cols], tr.label)
    p = m.predict_proba(te[cols])[:, 1]
    return {"ROC-AUC": roc_auc_score(te.label, p), "PR-AUC": average_precision_score(te.label, p),
            "PR-AUC of random guessing": float(te.label.mean())}


def shortcut_test(df: pd.DataFrame) -> dict:
    """If birth time alone predicts the label, the classes are not time-matched. Expect about 0.5 ROC-AUC."""
    r = _single_feature_auc(df, ["first_ts"])
    return {"ROC-AUC (birth time only)": r["ROC-AUC"], "PR-AUC (birth time only)": r["PR-AUC"],
            "PR-AUC of random guessing": r["PR-AUC of random guessing"]}


def single_feature_tests(df: pd.DataFrame, cols=("first_ts", "n_events", "uniq_senders", "n_tx_out")) -> pd.DataFrame:
    """One model per single feature. Anything near 1.0 is a shortcut worth explaining in the thesis.

    first_ts must stay near 0.5. The behaviour features are allowed to score well
    (they are real signal), but a very high score from a sampling artefact such as
    n_events is a warning sign, not a result.
    """
    rows = []
    for c in cols:
        if c not in df.columns:
            continue
        r = _single_feature_auc(df, [c])
        rows.append({"feature": c, **r})
    return pd.DataFrame(rows).set_index("feature").round(3)


# -------------------------------------------------------------- graph connectivity
def connectivity_check(accounts: pd.DataFrame, events: pd.DataFrame, verbose: bool = True) -> dict:
    """Do the sampled accounts share counterparties, or is each one an isolated star?

    A Temporal Graph Network only beats a sequence model when the accounts are
    actually connected. Two accounts count as linked when one pays the other, or
    when both touch the same outside address. Run this before committing to the TGN.
    """
    addrs = set(accounts.address.astype(str).str.lower())
    ev = events[["account", "from", "to"]].copy()
    for c in ("account", "from", "to"):
        ev[c] = ev[c].fillna("").astype(str).str.lower()
    pairs = pd.concat([ev[["account", "from"]].rename(columns={"from": "cp"}),
                       ev[["account", "to"]].rename(columns={"to": "cp"})])
    pairs = pairs[(pairs.cp != "") & (pairs.cp != pairs.account) & (pairs.account.isin(addrs))].drop_duplicates()

    per_account = pairs.groupby("account").cp.nunique()
    per_cp = pairs.groupby("cp").account.nunique()
    shared = per_cp[per_cp >= 2]

    parent = {a: a for a in addrs}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    for _, grp in pairs[pairs.cp.isin(shared.index)].groupby("cp").account:
        members = [a for a in grp.unique() if a in parent]
        for other in members[1:]:
            union(members[0], other)
    for a, c in pairs[pairs.cp.isin(addrs)].itertuples(index=False):
        if a in parent and c in parent:
            union(a, c)

    sizes = pd.Series([find(a) for a in parent]).value_counts()
    out = {
        "accounts": len(addrs),
        "distinct_counterparties": int(per_cp.shape[0]),
        "counterparties_shared_by_2plus_accounts": int(shared.shape[0]),
        "median_counterparties_per_account": float(per_account.median()) if len(per_account) else 0.0,
        "accounts_with_no_shared_counterparty": int(sizes[sizes == 1].shape[0]),
        "largest_component": int(sizes.max()),
        "largest_component_share": float(sizes.max() / len(addrs)),
        "n_components": int(sizes.shape[0]),
    }
    if verbose:
        print(json.dumps(out, indent=1))
        share = out["largest_component_share"]
        if share >= 0.30:
            print("\nVerdict: the accounts are connected enough for a graph model. Keep the TGN as the main model,")
            print("and watch for leakage: a shared drainer address can link a training account to a test account.")
        elif share >= 0.10:
            print("\nVerdict: partly connected. Build GraphSAGE/GAT first and compare honestly against a")
            print("sequence-only model before claiming the graph helps.")
        else:
            print("\nVerdict: mostly isolated stars. A temporal SEQUENCE model (GRU or small Transformer over")
            print("each account's events) is the better main model; say so in the thesis and adjust the title wording.")
    return out


# --------------------------------------------------------------------------- drift
def monthly_drift(df: pd.DataFrame, cols: list[str], first_eval_month: str):
    """Static model (trained once before first_eval_month) vs. retrained every month, PR-AUC per month."""
    months = sorted(m for m in df.first_month.unique() if m >= first_eval_month)
    start0 = pd.Timestamp(first_eval_month + "-01", tz="UTC").timestamp()
    name = "Gradient Boosting (HGB)"
    base = df[df.available_at < start0]
    static = HistGradientBoostingClassifier(class_weight="balanced", random_state=SEED).fit(_prep(base[cols].astype(float), name), base.label)
    rows = []
    for m in months:
        ev = df[df.first_month == m]
        if ev.label.nunique() < 2 or ev.label.sum() < 5:
            continue
        s = pd.Timestamp(m + "-01", tz="UTC").timestamp()
        tr = df[df.available_at < s]
        rolling = HistGradientBoostingClassifier(class_weight="balanced", random_state=SEED).fit(_prep(tr[cols].astype(float), name), tr.label)
        Xe = _prep(ev[cols].astype(float), name)
        rows.append({"month": m, "n": len(ev), "phishing": int(ev.label.sum()),
                     "static_pr_auc": average_precision_score(ev.label, static.predict_proba(Xe)[:, 1]),
                     "retrained_pr_auc": average_precision_score(ev.label, rolling.predict_proba(Xe)[:, 1]),
                     "prevalence": float(ev.label.mean())})
    return pd.DataFrame(rows)


def importance(model, test, cols, name="Gradient Boosting (HGB)", top=12):
    pi = permutation_importance(model, _prep(test[cols].astype(float), name), test.label, scoring="average_precision",
                                n_repeats=10, random_state=SEED, n_jobs=-1)
    return pd.Series(pi.importances_mean, index=cols).sort_values(ascending=False).head(top)


def label_check_sample(df: pd.DataFrame, n: int = 50, seed: int = SEED) -> pd.DataFrame:
    s = pd.concat([df[df.label == 1].sample(min(n, int(df.label.sum())), random_state=seed),
                   df[df.label == 0].sample(min(n, int((df.label == 0).sum())), random_state=seed)])
    s = s[["address", "label", "first_month", "n_events", "uniq_senders"]].copy()
    s["etherscan"] = "https://etherscan.io/address/" + s.address
    s["my_verdict"] = ""  # fill in: phishing / normal / unsure
    s["notes"] = ""
    return s.sample(frac=1, random_state=seed)  # shuffled, so you check without bias
