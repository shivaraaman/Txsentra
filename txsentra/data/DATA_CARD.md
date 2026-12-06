# Txsentra dataset v2: data card

Built: 2026-12-06 07:30 UTC. Labels retrieved: 2026-12-06.

## What one row is
One Ethereum externally owned account (EOA). Its features may use only its first 30 days of activity (normal, internal and ERC-20 transfers), starting at its first on-chain activity (birth).

## Counts
- Accounts: 12,855 (2,571 phishing, 10,284 normal)
- Events (transfers): 260,691
- Months: 2017-06 to 2023-08 (64 months)

## How each class was chosen
- Phishing: addresses on the public lists below, kept if they are EOAs with activity; capped per birth month.
- Normal: senders of nonce-0 transactions in randomly sampled blocks (brand-new accounts), not on any list, dated with the same method, and accepted only for months where phishing accounts exist.
- Both classes: at least 2 transfers in the first 30 days; accounts with 10,000+ rows in a list were dropped.
- Both classes: sent at least one transaction in the first 30 days (scope rule, applied before balancing). Normal accounts all pass by construction; receive-only phishing accounts are removed so that 'never sent' cannot act as a label shortcut.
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
| 2017-06       |       56 |         14 |
| 2017-07       |      124 |         31 |
| 2017-08       |      128 |         32 |
| 2017-09       |      172 |         43 |
| 2017-10       |      148 |         37 |
| 2017-11       |      140 |         35 |
| 2017-12       |      148 |         37 |
| 2018-01       |      216 |         54 |
| 2018-02       |      200 |         50 |
| 2018-03       |      192 |         48 |
| 2018-04       |      196 |         49 |
| 2018-05       |      184 |         46 |
| 2018-06       |      180 |         45 |
| 2018-07       |      144 |         36 |
| 2018-08       |      156 |         39 |
| 2018-09       |      188 |         47 |
| 2018-10       |      136 |         34 |
| 2018-11       |      168 |         42 |
| 2018-12       |      112 |         28 |
| 2019-01       |       24 |          6 |
| 2019-02       |       68 |         17 |
| 2019-03       |       60 |         15 |
| 2019-04       |       76 |         19 |
| 2019-05       |      108 |         27 |
| 2019-06       |      120 |         30 |
| 2019-07       |      156 |         39 |
| 2019-08       |       80 |         20 |
| 2019-09       |       88 |         22 |
| 2019-10       |       52 |         13 |
| 2019-11       |      116 |         29 |
| 2019-12       |      160 |         40 |
| 2020-01       |      172 |         43 |
| 2020-02       |      184 |         46 |
| 2020-03       |      152 |         38 |
| 2020-04       |      172 |         43 |
| 2020-05       |      212 |         53 |
| 2020-06       |      100 |         25 |
| 2020-07       |      232 |         58 |
| 2020-08       |      208 |         52 |
| 2020-09       |      228 |         57 |
| 2020-10       |      232 |         58 |
| 2020-11       |      196 |         49 |
| 2020-12       |       60 |         15 |
| 2021-01       |      108 |         27 |
| 2021-02       |      168 |         42 |
| 2021-10       |       96 |         24 |
| 2021-11       |      108 |         27 |
| 2021-12       |      160 |         40 |
| 2022-01       |      228 |         57 |
| 2022-02       |      192 |         48 |
| 2022-03       |      224 |         56 |
| 2022-04       |      220 |         55 |
| 2022-05       |      216 |         54 |
| 2022-06       |      220 |         55 |
| 2022-07       |      212 |         53 |
| 2022-08       |      232 |         58 |
| 2022-09       |      152 |         38 |
| 2022-10       |      224 |         56 |
| 2022-11       |      220 |         55 |
| 2022-12       |      228 |         57 |
| 2023-01       |      148 |         37 |
| 2023-02       |      212 |         53 |
| 2023-03       |      232 |         58 |
| 2023-08       |      240 |         60 |