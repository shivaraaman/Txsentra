"""Txsentra data collection.

Builds a fair, time-matched Ethereum phishing dataset with the free Etherscan API V2:

1. Download public phishing address lists (labels).
2. Keep externally owned accounts (EOAs) only.
3. Date every account by its first on-chain activity ("birth").
4. Sample normal accounts born in the SAME months, by picking random blocks and
   taking senders of nonce-0 transactions (brand-new accounts).
5. Download each account's first 30 days of activity (normal, internal and
   ERC-20 transfers).
6. Filter, balance per month and write accounts.parquet, events.parquet and a data card.

Every API answer is cached on disk, so a stopped run resumes where it left off.
"""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import json
import os
import random
import re
import time

import numpy as np
import pandas as pd

ETHERSCAN_URL = "https://api.etherscan.io/v2/api"
WINDOW_DAYS = 30
DAY = 86_400
ADDR_RE = re.compile(r"0x[0-9a-fA-F]{40}")
LIST_ACTIONS = ("txlist", "txlistinternal", "tokentx")

LABEL_SOURCES = {
    # Etherscan "phish-hack" labels, exported by Forta from Luabase (columns: address, is_contract, ...)
    "forta_etherscan_phish_hack": "https://raw.githubusercontent.com/forta-network/labelled-datasets/main/labels/1/phishing_scams.csv",
    # MyEtherWallet community darklist (addresses that deserve a warning)
    "mew_darklist": "https://raw.githubusercontent.com/MyEtherWallet/ethereum-lists/master/src/addresses/addresses-darklist.json",
    # ScamSniffer open-source scam database (drainer-era addresses)
    "scamsniffer": "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/address.json",
    # Fraud-flagged accounts used in earlier papers (Kaggle + Etherscan, via eltontay, MIT)
    "eltontay_fraud_flag": "https://raw.githubusercontent.com/eltontay/Ethereum-Fraud-Detection/main/Data/address_data_combined_ts.csv",
}


class BudgetExhausted(Exception):
    """The daily API budget is used up. Rerun tomorrow; nothing is lost."""


class EtherscanError(Exception):
    pass


def now_ts() -> int:
    return int(time.time())


def month_of(ts) -> str:
    return dt.datetime.fromtimestamp(int(ts), dt.timezone.utc).strftime("%Y-%m")


def month_start_ts(month: str) -> int:
    y, m = map(int, month.split("-"))
    return int(dt.datetime(y, m, 1, tzinfo=dt.timezone.utc).timestamp())


def next_month(month: str) -> str:
    y, m = map(int, month.split("-"))
    return f"{y + (m == 12)}-{(m % 12) + 1:02d}"


def month_range(start: str, end: str) -> list[str]:
    out, m = [], start
    while m <= end:
        out.append(m)
        m = next_month(m)
    return out


def save_table(df: pd.DataFrame, path_no_ext: str) -> str:
    """Parquet when pyarrow is installed (Colab has it), else gzipped CSV."""
    try:
        df.to_parquet(path_no_ext + ".parquet", index=False)
        return path_no_ext + ".parquet"
    except ImportError:
        df.to_csv(path_no_ext + ".csv.gz", index=False)
        return path_no_ext + ".csv.gz"


def load_table(path_no_ext: str) -> pd.DataFrame:
    if os.path.exists(path_no_ext + ".parquet"):
        return pd.read_parquet(path_no_ext + ".parquet")
    return pd.read_csv(path_no_ext + ".csv.gz", dtype={"method_id": str, "token": str, "contract_created": str})


# --------------------------------------------------------------------------- API client
class Etherscan:
    def __init__(self, api_key: str, data_dir: str, calls_per_sec: float = 2.5,
                 daily_budget: int = 90_000, chainid: int = 1, verbose: bool = True):
        if not api_key:
            raise ValueError("No Etherscan API key. Add ETHERSCAN_API_KEY in Colab Secrets (key icon).")
        self.key, self.chainid, self.verbose = api_key, chainid, verbose
        self.cache_dir = os.path.join(data_dir, "api_cache")
        os.makedirs(self.cache_dir, exist_ok=True)
        self.min_gap = 1.0 / calls_per_sec
        self.daily_budget = daily_budget
        self._last = 0.0
        self._usage_path = os.path.join(data_dir, "api_usage.json")
        self.usage = json.load(open(self._usage_path)) if os.path.exists(self._usage_path) else {}
        self.network_calls = 0
        self.cache_hits = 0

    # -- bookkeeping
    @staticmethod
    def _today() -> str:
        return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")

    def used_today(self) -> int:
        return self.usage.get(self._today(), 0)

    def _count(self):
        d = self._today()
        self.usage[d] = self.usage.get(d, 0) + 1
        self.network_calls += 1
        if self.network_calls % 25 == 0:
            json.dump(self.usage, open(self._usage_path, "w"))

    def save_usage(self):
        json.dump(self.usage, open(self._usage_path, "w"))

    def _cache_path(self, params: dict) -> str:
        h = hashlib.sha1(json.dumps(sorted(params.items())).encode()).hexdigest()
        return os.path.join(self.cache_dir, h[:2], h + ".json.gz")

    # -- network (replaced in demo mode)
    def _http_get(self, params: dict) -> dict:
        import requests
        r = requests.get(ETHERSCAN_URL, params=params, timeout=40)
        r.raise_for_status()
        return r.json()

    def call(self, cache: bool = True, **params):
        params = {k: str(v) for k, v in params.items()}
        path = self._cache_path(params)
        if cache and os.path.exists(path):
            self.cache_hits += 1
            with gzip.open(path, "rt") as f:
                return json.load(f)
        if self.used_today() >= self.daily_budget:
            self.save_usage()
            raise BudgetExhausted(f"Used {self.used_today():,} calls today (budget {self.daily_budget:,}). Rerun after 00:00 UTC.")
        err = None
        for attempt in range(6):
            wait = self.min_gap - (time.time() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.time()
            try:
                data = self._http_get({**params, "chainid": self.chainid, "apikey": self.key})
            except Exception as e:  # network hiccup
                err = e
                time.sleep(min(30, 2 ** attempt))
                continue
            self._count()
            result = data.get("result")
            if "jsonrpc" in data:  # proxy endpoints
                if "error" in data:
                    raise EtherscanError(str(data["error"]))
                if isinstance(result, str) and "rate limit" in result.lower():
                    time.sleep(1 + attempt)
                    continue
                out = result
                break
            status, text = str(data.get("status")), f"{data.get('message', '')} {result}".lower()
            if status == "1":
                out = result
                break
            if "no transactions found" in text or "no records found" in text or "no data found" in text or result == []:
                out = []
                break
            if "daily" in text:
                self.save_usage()
                raise BudgetExhausted(text)
            if "rate limit" in text or "timeout" in text or "busy" in text:
                time.sleep(1 + attempt)
                err = text
                continue
            raise EtherscanError(text)
        else:
            raise EtherscanError(f"Gave up after retries: {err}")
        if cache:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with gzip.open(path, "wt") as f:
                json.dump(out, f)
        return out

    # -- endpoints
    def latest_block(self) -> int:
        return int(self.call(cache=False, module="proxy", action="eth_blockNumber"), 16)

    def block_at(self, ts: int) -> int:
        return int(self.call(module="block", action="getblocknobytime", timestamp=int(ts), closest="before"))

    def block(self, number: int) -> dict:
        return self.call(module="proxy", action="eth_getBlockByNumber", tag=hex(number), boolean="true") or {}

    def account_list(self, action: str, address: str, startblock: int = 0, endblock: int = 99_999_999,
                     sort: str = "asc", offset: int = 10_000) -> list:
        return self.call(module="account", action=action, address=address.lower(), startblock=startblock,
                         endblock=endblock, page=1, offset=offset, sort=sort) or []

    def contract_creations(self, addresses: list[str]) -> list:
        return self.call(module="contract", action="getcontractcreation",
                         contractaddresses=",".join(a.lower() for a in addresses)) or []


# --------------------------------------------------------------------------- block clock
class BlockClock:
    """Maps timestamps to block numbers by interpolating between month boundaries (2 calls per month)."""

    def __init__(self, es: Etherscan, start_month: str, end_month: str):
        self.es = es
        months = month_range(start_month, next_month(next_month(end_month)))
        latest = es.latest_block()
        self.points = []
        for m in months:
            ts = month_start_ts(m)
            if ts >= now_ts():
                self.points.append((now_ts(), latest))
                break
            self.points.append((ts, es.block_at(ts)))
        if self.points[-1][0] < now_ts() - DAY:
            self.points.append((now_ts(), latest))

    def block_for(self, ts: float) -> int:
        pts = self.points
        if ts <= pts[0][0]:
            return pts[0][1]
        for (t0, b0), (t1, b1) in zip(pts, pts[1:]):
            if t0 <= ts <= t1:
                return int(b0 + (b1 - b0) * (ts - t0) / max(1, t1 - t0))
        return pts[-1][1]

    def month_blocks(self, month: str) -> tuple[int, int]:
        return self.block_for(month_start_ts(month)), self.block_for(month_start_ts(next_month(month)) - 1)


# --------------------------------------------------------------------------- labels
def _addresses_in(obj) -> set[str]:
    found = set()
    if isinstance(obj, str):
        found.update(a.lower() for a in ADDR_RE.findall(obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            found |= _addresses_in(k) | _addresses_in(v)
    elif isinstance(obj, list):
        for v in obj:
            found |= _addresses_in(v)
    return found


def parse_label_file(name: str, path: str) -> set[str]:
    if path.endswith(".json"):
        return {a for a in _addresses_in(json.load(open(path))) if len(a) == 42}
    df = pd.read_csv(path, dtype=str, low_memory=False)
    cols = {c.lower(): c for c in df.columns}
    if "flag" in cols:  # fraud-flag datasets: keep FLAG == 1
        df = df[pd.to_numeric(df[cols["flag"]], errors="coerce") == 1]
    col = cols.get("address") or next((c for c in df.columns if "address" in c.lower()), None)
    if col is None:
        return set()
    return {a.lower() for a in df[col].dropna() if ADDR_RE.fullmatch(str(a).strip())}


def collect_labels(data_dir: str, sources: dict = LABEL_SOURCES, extra_csv: str | None = None,
                   downloader=None) -> pd.DataFrame:
    """Download every label list, keep a raw copy, and merge into labels.csv (one row per address)."""
    raw_dir = os.path.join(data_dir, "labels_raw")
    os.makedirs(raw_dir, exist_ok=True)
    by_addr: dict[str, set] = {}
    report = []
    for name, url in sources.items():
        ext = ".json" if url.endswith(".json") else ".csv"
        path = os.path.join(raw_dir, name + ext)
        try:
            if not os.path.exists(path):
                if downloader:
                    downloader(name, path)
                else:
                    import requests
                    r = requests.get(url, timeout=60)
                    r.raise_for_status()
                    open(path, "wb").write(r.content)
            addrs = parse_label_file(name, path)
            report.append((name, len(addrs), "ok"))
        except Exception as e:  # one broken source must not stop the others
            addrs = set()
            report.append((name, 0, f"skipped: {str(e)[:80]}"))
        for a in addrs:
            by_addr.setdefault(a, set()).add(name)
    if extra_csv and os.path.exists(extra_csv):
        addrs = parse_label_file("extra", extra_csv)
        report.append(("extra_csv", len(addrs), "ok"))
        for a in addrs:
            by_addr.setdefault(a, set()).add("extra_csv")
    labels = pd.DataFrame({"address": list(by_addr), "sources": ["|".join(sorted(s)) for s in by_addr.values()]})
    labels["n_sources"] = labels.sources.str.count(r"\|") + 1
    labels.to_csv(os.path.join(data_dir, "labels.csv"), index=False)
    json.dump({"retrieved_utc": dt.datetime.now(dt.timezone.utc).isoformat(), "sources": report},
              open(os.path.join(data_dir, "labels_sources.json"), "w"), indent=1)
    print(pd.DataFrame(report, columns=["source", "addresses", "status"]).to_string(index=False))
    print(f"Unique labelled addresses: {len(labels):,}")
    return labels


def keep_eoas(es: Etherscan, labels: pd.DataFrame, data_dir: str) -> pd.DataFrame:
    """Drop smart contracts (5 addresses per call). Phishing *accounts* are what we score."""
    addrs = labels.address.tolist()
    contracts = set()
    for i in range(0, len(addrs), 5):
        for row in es.contract_creations(addrs[i:i + 5]):
            if isinstance(row, dict) and row.get("contractAddress"):
                contracts.add(row["contractAddress"].lower())
        if i % 500 == 0 and es.verbose:
            print(f"  contract check {i:,}/{len(addrs):,}  contracts so far {len(contracts):,}", end="\r")
    labels = labels.assign(is_contract=labels.address.isin(contracts))
    labels.to_csv(os.path.join(data_dir, "labels.csv"), index=False)
    print(f"\nContracts removed: {labels.is_contract.sum():,}. EOAs kept: {(~labels.is_contract).sum():,}")
    return labels[~labels.is_contract].copy()


# --------------------------------------------------------------------------- dating
def first_seen(es: Etherscan, address: str) -> dict | None:
    """Earliest activity across normal, internal and token transfers (3 calls, all cached)."""
    best = None
    for action in LIST_ACTIONS:
        rows = es.account_list(action, address, offset=1, sort="asc")
        if rows:
            r = rows[0]
            cand = (int(r["timeStamp"]), int(r["blockNumber"]), action)
            if best is None or cand < best:
                best = cand
    if best is None:
        return None
    return {"address": address, "first_ts": best[0], "first_block": best[1], "first_kind": best[2],
            "first_month": month_of(best[0])}


def date_accounts(es: Etherscan, addresses: list[str], out_csv: str, label: int) -> pd.DataFrame:
    done = pd.read_csv(out_csv) if os.path.exists(out_csv) else pd.DataFrame(columns=["address"])
    seen = set(done.address)
    todo = [a for a in addresses if a not in seen]
    rows = []
    try:
        for i, a in enumerate(todo, 1):
            r = first_seen(es, a)
            rows.append(r or {"address": a, "first_ts": np.nan})
            if i % 100 == 0:
                _append(out_csv, rows, label)
                rows = []
                print(f"  dated {i:,}/{len(todo):,}  calls today {es.used_today():,}", end="\r")
    finally:
        _append(out_csv, rows, label)
        es.save_usage()
    df = pd.read_csv(out_csv)
    print(f"\nDated {df.first_ts.notna().sum():,} of {len(df):,} (others have no activity)")
    return df


def _append(path: str, rows: list, label: int):
    if not rows:
        return
    df = pd.DataFrame(rows)
    df["label"] = label
    df.to_csv(path, mode="a", header=not os.path.exists(path), index=False)


def plan_months(phish: pd.DataFrame, min_per_month: int = 20, cap_per_month: int = 60,
                start: str | None = None, end: str | None = None, seed: int = 7) -> pd.DataFrame:
    """Keep months with enough phishing births; cap each month so no period dominates."""
    p = phish.dropna(subset=["first_ts"]).copy()
    p = p[p.first_ts + WINDOW_DAYS * DAY < now_ts() - DAY]  # full 30-day window must exist
    counts = p.first_month.value_counts()
    months = sorted(m for m, n in counts.items() if n >= min_per_month
                    and (start is None or m >= start) and (end is None or m <= end))
    p = p[p.first_month.isin(months)]
    p = p.sample(frac=1, random_state=seed)
    p = p[p.groupby("first_month").cumcount() < cap_per_month].sort_values("first_ts")
    print(f"Months kept: {len(months)} ({months[0] if months else '-'} → {months[-1] if months else '-'}); "
          f"phishing accounts selected: {len(p):,}")
    return p


# --------------------------------------------------------------------------- normal sampling
def sample_normals(es: Etherscan, clock: BlockClock, need: dict[str, int], exclude: set[str], out_csv: str,
                   seed: int = 7, max_blocks_per_month: int = 400, per_block: int = 3) -> pd.DataFrame:
    """Random blocks → senders of nonce-0 transactions → date them → accept if born in a month we still need."""
    rng = random.Random(seed)
    have = pd.read_csv(out_csv) if os.path.exists(out_csv) else pd.DataFrame(columns=["address", "first_month"])
    got = have.dropna(subset=["first_month"]).first_month.value_counts().to_dict() if len(have) else {}
    seen = set(have.address) | set(exclude)
    rows = []
    try:
        for month in sorted(need):
            lo, hi = clock.month_blocks(month)
            tries = 0
            while got.get(month, 0) < need[month] and tries < max_blocks_per_month:
                tries += 1
                blk = es.block(rng.randint(lo, hi))
                fresh = [t["from"].lower() for t in blk.get("transactions", [])
                         if isinstance(t, dict) and t.get("nonce") in ("0x0", "0x00", "0")]
                rng.shuffle(fresh)
                for a in fresh[:per_block]:
                    if a in seen:
                        continue
                    seen.add(a)
                    r = first_seen(es, a)
                    if r is None:
                        continue
                    if r["first_month"] in need and got.get(r["first_month"], 0) < need[r["first_month"]] \
                            and r["first_ts"] + WINDOW_DAYS * DAY < now_ts() - DAY:
                        got[r["first_month"]] = got.get(r["first_month"], 0) + 1
                        rows.append(r)
                if len(rows) >= 50:
                    _append(out_csv, rows, 0)
                    rows = []
            print(f"  {month}: normals {got.get(month, 0)}/{need[month]}  blocks tried {tries}  "
                  f"calls today {es.used_today():,}")
    finally:
        _append(out_csv, rows, 0)
        es.save_usage()
    return pd.read_csv(out_csv)


# --------------------------------------------------------------------------- 30-day activity
def _events_for(es: Etherscan, clock: BlockClock, acc) -> tuple[list, bool]:
    start_ts = int(acc.first_ts)
    end_ts = start_ts + WINDOW_DAYS * DAY
    end_block = clock.block_for(end_ts) + 600
    events, truncated = [], False
    for action in LIST_ACTIONS:
        rows = es.account_list(action, acc.address, startblock=int(acc.first_block), endblock=end_block)
        truncated |= len(rows) >= 10_000
        for r in rows:
            ts = int(r["timeStamp"])
            if ts > end_ts:
                continue
            kind = {"txlist": "tx", "txlistinternal": "internal", "tokentx": "erc20"}[action]
            dec = int(r.get("tokenDecimal") or 18) if kind == "erc20" else 18
            try:
                amount = int(r.get("value") or 0) / 10 ** dec
            except ValueError:
                amount = np.nan
            events.append({
                "account": acc.address, "kind": kind, "ts": ts, "block": int(r["blockNumber"]),
                "hash": r.get("hash", ""), "from": (r.get("from") or "").lower(), "to": (r.get("to") or "").lower(),
                "amount": amount, "is_error": int(r.get("isError") or 0),
                "method_id": (r.get("input") or "")[:10] if kind == "tx" else "",
                "contract_created": (r.get("contractAddress") or "").lower() if kind != "erc20" else "",
                "token": (r.get("contractAddress") or "").lower() if kind == "erc20" else "",
                "token_symbol": r.get("tokenSymbol", "") if kind == "erc20" else "",
            })
    return events, truncated


def pull_windows(es: Etherscan, clock: BlockClock, accounts: pd.DataFrame, data_dir: str) -> tuple[pd.DataFrame, pd.DataFrame]:
    all_events, info = [], []
    try:
        for i, acc in enumerate(accounts.itertuples(index=False), 1):
            ev, trunc = _events_for(es, clock, acc)
            all_events.extend(ev)
            info.append({"address": acc.address, "n_events": len(ev), "truncated": trunc})
            if i % 100 == 0:
                print(f"  windows {i:,}/{len(accounts):,}  calls today {es.used_today():,}", end="\r")
    finally:
        es.save_usage()
    print()
    ev = pd.DataFrame(all_events)
    inf = pd.DataFrame(info)
    return ev, inf


def finalize(accounts: pd.DataFrame, events: pd.DataFrame, info: pd.DataFrame, data_dir: str,
             min_events: int = 3, normals_per_phish: int = 4, seed: int = 7,
             require_sent: bool = True) -> pd.DataFrame:
    acc = accounts.merge(info, on="address", how="inner")
    acc = acc[(acc.n_events >= min_events) & (~acc.truncated)]
    if require_sent:
        # Scope rule: the account must have SENT at least one transaction in its window.
        # Normal accounts are sampled as nonce-0 senders, so all of them pass; about 11% of
        # phishing accounts are receive-only. Keeping those would let a model learn
        # "never sent = phisher", a sampling artefact. Applied BEFORE balancing, so every
        # month still ends up at exactly `normals_per_phish` normals per phishing account.
        frm = events["from"].fillna("").astype(str)
        sent = events[(events.kind == "tx") & (frm == events.account)].groupby("account").size()
        n_sent = acc.address.map(sent).fillna(0)
        dropped = acc[n_sent < 1]
        print(f"Scope rule (sent at least 1 tx): dropped {len(dropped):,} accounts "
              f"({int(dropped.label.sum()):,} phishing, {int((dropped.label == 0).sum()):,} normal)")
        acc = acc[n_sent >= 1]
    # balance: at most `normals_per_phish` normals per phishing account in every month
    keep = []
    for m, g in acc.groupby("first_month"):
        ph, no = g[g.label == 1], g[g.label == 0]
        if len(ph) == 0:
            continue
        keep += [ph, no.sample(min(len(no), normals_per_phish * len(ph)), random_state=seed)]
    acc = pd.concat(keep).sort_values("first_ts").reset_index(drop=True)
    acc["available_at"] = acc.first_ts + WINDOW_DAYS * DAY
    events = events[events.account.isin(acc.address)].reset_index(drop=True)
    save_table(acc, os.path.join(data_dir, "accounts"))
    save_table(events, os.path.join(data_dir, "events"))
    write_data_card(acc, events, data_dir, min_events, normals_per_phish, require_sent)
    return acc


def write_data_card(acc: pd.DataFrame, events: pd.DataFrame, data_dir: str, min_events: int, ratio: int,
                    require_sent: bool = False):
    src = json.load(open(os.path.join(data_dir, "labels_sources.json"))) if os.path.exists(
        os.path.join(data_dir, "labels_sources.json")) else {"sources": [], "retrieved_utc": "?"}
    per_month = acc.groupby(["first_month", "label"]).size().unstack(fill_value=0).rename(columns={0: "normal", 1: "phishing"})
    lines = [
        "# Txsentra dataset v2: data card", "",
        f"Built: {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC. Labels retrieved: {src.get('retrieved_utc', '?')[:10]}.", "",
        "## What one row is",
        "One Ethereum externally owned account (EOA). Its features may use only its first 30 days of activity "
        "(normal, internal and ERC-20 transfers), starting at its first on-chain activity (birth).", "",
        "## Counts",
        f"- Accounts: {len(acc):,} ({int(acc.label.sum()):,} phishing, {int((acc.label == 0).sum()):,} normal)",
        f"- Events (transfers): {len(events):,}",
        f"- Months: {acc.first_month.min()} to {acc.first_month.max()} ({acc.first_month.nunique()} months)", "",
        "## How each class was chosen",
        "- Phishing: addresses on the public lists below, kept if they are EOAs with activity; capped per birth month.",
        "- Normal: senders of nonce-0 transactions in randomly sampled blocks (brand-new accounts), "
        "not on any list, dated with the same method, and accepted only for months where phishing accounts exist.",
        f"- Both classes: at least {min_events} transfers in the first 30 days; accounts with 10,000+ rows in a list were dropped.",
        *(["- Both classes: sent at least one transaction in the first 30 days (scope rule, applied before "
            "balancing). Normal accounts all pass by construction; receive-only phishing accounts are removed so "
            "that 'never sent' cannot act as a label shortcut."] if require_sent else []),
        f"- Balance: at most {ratio} normal accounts per phishing account in each birth month.", "",
        "## Label sources",
        *[f"- {name}: {n:,} addresses ({status})" for name, n, status in src.get("sources", [])], "",
        "## Known limits",
        "- Labels are community reports: some may be wrong, and some 'normal' accounts may be unreported phishers.",
        "- Phishing smart contracts are out of scope (EOAs only).",
        "- Label lists are snapshots; recent months may have fewer labels.", "",
        "## Accounts per birth month", "", per_month.to_markdown() if hasattr(per_month, "to_markdown") else per_month.to_string(),
    ]
    open(os.path.join(data_dir, "DATA_CARD.md"), "w").write("\n".join(lines))
    print("\n".join(lines[:14]))


# --------------------------------------------------------------------------- demo mode (no key, no network)
class DemoEtherscan(Etherscan):
    """A synthetic chain that answers like Etherscan. Lets you rehearse the whole pipeline offline."""
    GENESIS_TS, GENESIS_BLOCK, BLOCK_TIME = 1_609_459_200, 11_565_000, 12  # 2021-01-01

    def __init__(self, data_dir: str, **kw):
        super().__init__("DEMO", data_dir, calls_per_sec=10_000, daily_budget=10**9, verbose=False)
        self.end_ts = self.GENESIS_TS + 4 * 365 * DAY  # synthetic chain runs to ~2025
        self.phish = set()

    def _ts_block(self, ts):
        return self.GENESIS_BLOCK + (int(ts) - self.GENESIS_TS) // self.BLOCK_TIME

    def _block_ts(self, b):
        return self.GENESIS_TS + (int(b) - self.GENESIS_BLOCK) * self.BLOCK_TIME

    @staticmethod
    def _addr(seed: str) -> str:
        return "0x" + hashlib.sha1(seed.encode()).hexdigest()[:40]

    def make_labels(self, n=900, seed=1):
        rng = random.Random(seed)
        addrs = []
        for i in range(n):
            b = rng.randint(self._ts_block(self.GENESIS_TS + 10 * DAY), self._ts_block(self.end_ts - 60 * DAY))
            a = "0x" + f"{b:010x}" + hashlib.sha1(f"p{i}".encode()).hexdigest()[:30]
            addrs.append(a)
        self.phish = set(addrs)
        return addrs

    def _birth(self, a):
        try:
            return self._block_ts(int(a[2:12], 16)) - 3600
        except ValueError:
            return self.GENESIS_TS

    def _history(self, a):
        rng = random.Random(a)
        birth, is_p = self._birth(a), a in self.phish
        ev = []
        n = rng.randint(4, 40) if is_p else rng.randint(1, 25)
        t = birth
        funder = self._addr("cex" + str(rng.randint(0, 20)))
        ev.append(("txlist", t, funder, a, rng.uniform(0.01, 2) * 1e18, "0x"))
        for k in range(n):
            t += int(rng.expovariate(1 / (6 * 3600 if is_p else 30 * 3600)))
            r = rng.random()
            if is_p and r < 0.5:  # victims send to the phisher
                ev.append(("txlist" if rng.random() < .6 else "tokentx", t, self._addr(f"v{a}{k}"), a, rng.uniform(.05, 3) * 1e18, "0x"))
            elif is_p and r < 0.7:
                ev.append(("txlist", t, a, self._addr("tok" + str(rng.randint(0, 5))), 0, "0x23b872dd"))
            elif r < 0.85:
                ev.append(("txlist", t, a, self._addr(f"o{rng.randint(0, 3 if not is_p else 50)}{a[:6]}"), rng.uniform(.01, 1) * 1e18, "0x"))
            else:
                ev.append(("txlistinternal", t, self._addr("dex"), a, rng.uniform(.01, .5) * 1e18, ""))
        return ev

    def _http_get(self, p):
        mod, act = p.get("module"), p.get("action")
        if mod == "proxy" and act == "eth_blockNumber":
            return {"jsonrpc": "2.0", "result": hex(self._ts_block(self.end_ts))}
        if mod == "block":
            return {"status": "1", "message": "OK", "result": str(self._ts_block(min(int(p["timestamp"]), self.end_ts)))}
        if mod == "proxy" and act == "eth_getBlockByNumber":
            b = int(p["tag"], 16)
            rng = random.Random(b)
            txs = []
            for i in range(60):
                if rng.random() < 0.05:  # a brand-new account sends its first tx
                    a = "0x" + f"{b:010x}" + hashlib.sha1(f"n{b}{i}".encode()).hexdigest()[:30]
                    txs.append({"from": a, "nonce": "0x0"})
                else:
                    txs.append({"from": self._addr(f"x{rng.random()}"), "nonce": hex(rng.randint(1, 500))})
            return {"jsonrpc": "2.0", "result": {"number": hex(b), "transactions": txs}}
        if mod == "contract":
            addrs = p["contractaddresses"].split(",")
            res = [{"contractAddress": a} for a in addrs if int(a[-2:], 16) < 8]
            return {"status": "1" if res else "0", "message": "OK" if res else "No data found", "result": res or None}
        if mod == "account":
            a = p["address"]
            ev = [e for e in self._history(a) if e[0] == act]
            ev = [e for e in ev if int(p["startblock"]) <= self._ts_block(e[1]) <= int(p["endblock"])]
            ev.sort(key=lambda e: e[1], reverse=p.get("sort") == "desc")
            ev = ev[: int(p.get("offset", 10_000))]
            rows = [{"timeStamp": str(e[1]), "blockNumber": str(self._ts_block(e[1])), "hash": "0x" + hashlib.sha1(f"{a}{e[1]}".encode()).hexdigest(),
                     "from": e[2], "to": e[3], "value": str(int(e[4])), "isError": "0", "input": e[5],
                     "contractAddress": self._addr("usdc") if act == "tokentx" else "", "tokenDecimal": "18", "tokenSymbol": "DEMO"}
                    for e in ev]
            return {"status": "1" if rows else "0", "message": "OK" if rows else "No transactions found", "result": rows}
        raise ValueError(p)
