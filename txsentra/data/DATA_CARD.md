# Txsentra dataset v1: data card

Built: 2026-11-28 12:17 UTC. Labels retrieved: 2026-11-28.

## What one row is
One Ethereum externally owned account (EOA). Its features may use only its first 30 days of activity (normal, internal and ERC-20 transfers), starting at its first on-chain activity (birth).

## Counts
- Accounts: 14,410 (2,882 phishing, 11,528 normal)
- Events (transfers): 278,332
- Months: 2017-06 to 2023-08 (64 months)

## How each class was chosen
- Phishing: addresses on the public lists below, kept if they are EOAs with activity; capped per birth month.
- Normal: senders of nonce-0 transactions in randomly sampled blocks (brand-new accounts), not on any list, dated with the same method, and accepted only for months where phishing accounts exist.
- Both classes: at least 2 transfers in the first 30 days; accounts with 10,000+ rows in a list were dropped.
- Balance: at most 4 normal accounts per phishing account in each birth month.

## Label sources
- forta_etherscan_phish_hack: 6,205 addresses (ok)
- mew_darklist: 652 addresses (ok)
- scamsniffer: 2,530 addresses (ok)
- eltontay_fraud_flag: 6,278 addresses (ok)

## Known limits
- Labels are community reports: some may be wrong, and some 'normal' accounts may be unreported phishers.
- Phishing smart contracts are out of scope (EOAs only).
- Label lists are snapshots; recent months may have fewer labels.

## Accounts per birth month

| first_month   |   normal |   phishing |
|:--------------|---------:|-----------:|
| 2017-06       |       64 |         16 |
| 2017-07       |      160 |         40 |
| 2017-08       |      144 |         36 |
| 2017-09       |      232 |         58 |
| 2017-10       |      172 |         43 |
| 2017-11       |      160 |         40 |
| 2017-12       |      168 |         42 |
| 2018-01       |      240 |         60 |
| 2018-02       |      228 |         57 |
| 2018-03       |      228 |         57 |
| 2018-04       |      224 |         56 |
| 2018-05       |      228 |         57 |
| 2018-06       |      228 |         57 |
| 2018-07       |      216 |         54 |
| 2018-08       |      220 |         55 |
| 2018-09       |      224 |         56 |
| 2018-10       |      160 |         40 |
| 2018-11       |      216 |         54 |
| 2018-12       |      136 |         34 |
| 2019-01       |       36 |          9 |
| 2019-02       |       68 |         17 |
| 2019-03       |       68 |         17 |
| 2019-04       |       88 |         22 |
| 2019-05       |      112 |         28 |
| 2019-06       |      144 |         36 |
| 2019-07       |      196 |         49 |
| 2019-08       |       80 |         20 |
| 2019-09       |       96 |         24 |
| 2019-10       |       80 |         20 |
| 2019-11       |      124 |         31 |
| 2019-12       |      180 |         45 |
| 2020-01       |      208 |         52 |
| 2020-02       |      196 |         49 |
| 2020-03       |      176 |         44 |
| 2020-04       |      172 |         43 |
| 2020-05       |      224 |         56 |
| 2020-06       |      108 |         27 |
| 2020-07       |      236 |         59 |
| 2020-08       |      224 |         56 |
| 2020-09       |      240 |         60 |
| 2020-10       |      236 |         59 |
| 2020-11       |      216 |         54 |
| 2020-12       |       60 |         15 |
| 2021-01       |      112 |         28 |
| 2021-02       |      188 |         47 |
| 2021-10       |      104 |         26 |
| 2021-11       |      108 |         27 |
| 2021-12       |      168 |         42 |
| 2022-01       |      240 |         60 |
| 2022-02       |      240 |         60 |
| 2022-03       |      240 |         60 |
| 2022-04       |      232 |         58 |
| 2022-05       |      236 |         59 |
| 2022-06       |      236 |         59 |
| 2022-07       |      236 |         59 |
| 2022-08       |      232 |         58 |
| 2022-09       |      160 |         40 |
| 2022-10       |      236 |         59 |
| 2022-11       |      228 |         57 |
| 2022-12       |      236 |         59 |
| 2023-01       |      184 |         46 |
| 2023-02       |      224 |         56 |
| 2023-03       |      232 |         58 |
| 2023-08       |      240 |         60 |