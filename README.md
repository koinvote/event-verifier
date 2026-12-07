# Event Verifier

Version: 6.0.0

This repository holds two tools, each built and run on its own:

- **verify-event** (this page) checks a payout report against the official payout calculation.
- **verify-reply** ([`reply-verifier/`](reply-verifier/README.md)) checks a reply's Bitcoin signature, its answer and its receipt, offline.

This tool verifies that a payout report CSV matches the official payout calculation.
It recomputes the allocation from the report's own inputs and compares every
paid address, amount and fee against what the report claims. For a current
(`units_v2`) report that means each address's units and payout; for an older
lottery report it means replaying the draw and comparing the winners.

## Which reports this version reads

The version number tracks the newest report format this build reads, so 6.0.0
reads version 6 and **every earlier format**. Run `--version` to see what you
have. A report from a newer format is refused rather than read with these
rules; the failure says so, and the answer is to pull the current build.

Six formats have been published, and the differences are in what can be
proven, not only in which columns are present:

- **Version 6** — the version 5 allocation with the lottery's names gone from
  the file: the header states `participant_count` (checked against the
  balance rows) instead of `winner_count`, has no `dust_threshold_satoshi`
  (the floor is `unit_floor_satoshi`), and each participant's row is
  `result_participant` with one amount, `final_reward_satoshi`.
  `example-v6.csv` is generated from the allocation; `example-backend-v6.csv`
  is the backend's own output.
- **Version 5** — proportional units. A report whose `distribution_algorithm`
  is `units_v2` pays every participating address its share of the holding
  score: the net pool is cut into `unit_count` units, the whole units of each
  address's share are paid outright (`units_guaranteed`), and the fractions
  are settled by one offset drawn from the seed (`draw_offset`), so each
  address's expected payout is exactly its share. Every input the allocation
  is recomputed from is in the header - the unit ladder (`unit_floor_satoshi`,
  `min_units`, `output_cap`, `fee_budget_percentage`) and the seed block's
  median fee rate (`seed_block_median_fee_rate_sat_vb`, checkable with
  `bitcoin-cli getblockstats <seed block> '["feerate_percentiles"]'`). The
  rate the platform paid (`fee_rate_milli_sat_vb`) only sets the unit's value
  in satoshi; it is held to the floor and to the fee cap, and when the cap is
  waived after a 72-hour wait (`fee_cap_waived`), the wait is checked against
  the seed block's and payout block's times. Every participant has a
  `result_winner` row (the row name is kept from the earlier formats; under
  `units_v2` it means a participant, paid or not). Two header columns keep
  their old names for the same reason: `winner_count` is always `0` in a
  `units_v2` report (the API's `winner_count` is the number of paid
  addresses), and `dust_threshold_satoshi` holds the payout unit floor.
  `example-v5.csv` is generated from the allocation itself, and its seed
  matters: substitute it and the report fails.
- **Version 4** — the payout transaction carries a short public summary of
  the event in an OP_RETURN output, and `op_return_vbytes` states how much
  space it takes. That space is part of the miner fee, so it is part of the
  fee this tool recomputes; `0` means the payout carries no summary. The
  summary's text is not in the report and is not checked here — read it on
  the payout transaction in any block explorer. `example-v4.csv`.
- **Version 3** — the settlement block became two. `score_block_height` ends
  the scoring window and `seed_block_height` supplies the draw, six blocks
  later; the gap is checked (see below). `example-v3.csv`.
- **Version 2** — the miner fee rate started coming from the node's own
  estimator at the moment of planning. That figure cannot be recomputed
  afterwards, because the mempool it described is gone, so these reports are
  audited against the policy they declare instead: the rate is at or above the
  floor stated in the report, both sections agree on it, and the miner fee is
  no more of the pool than the report says it may take. That is a weaker claim
  than version 1's arithmetic, and it is the honest one. `example-v2.csv`.
- **Version 1** — no `schema_version` column at all; its absence is what
  identifies the format. The fee rate was a constant times a multiplier, both
  stated in the report, so it is recomputed and proven. Two of these are
  bundled: `example.csv`, weighted by `holding_score_sat_blocks` (satoshi x
  blocks, crediting how much was held *and for how long*), and
  `example-legacy.csv`, weighted by the older `balance_satoshi` point-in-time
  snapshot. Both still verify.

Columns are matched by **name**, taken from the `type,...` row that precedes
each section, so a report that gains a column stays verifiable.

> **If you are upgrading from 1.0.0, please re-run any report that failed.**
> 1.0.0 read columns by fixed position. When the report gained a
> `referral_code` column, every field after it shifted by one, and 1.0.0
> reported correct payouts as unverifiable. That was a defect in this tool,
> not evidence of anything wrong with the payouts it rejected.

## Usage

1. Clone the repository
```
git clone https://github.com/koinvote/event-verifier.git
cd event-verifier
```

2. Build

Windows (CMD or PowerShell):
```
go build -o verify-event.exe main.go
```

macOS / Linux:
```
go build -o verify-event main.go
```

3. Run verification

Windows:
```
verify-event.exe --report <your-report-file.csv>
```

macOS / Linux:
```
./verify-event --report <your-report-file.csv>
```

To see which report formats your build reads, without giving it a report:
```
./verify-event --version
```

## Output

- Success:
  - `Verification passed. The payout allocation matches the report.` (a
    `units_v2` report) or `Verification passed. The lottery result matches
    the report.` (an older lottery report)
  - two or three lines naming what is left for you to check
- Failure:
  - `Verification failed. Possible causes: report file is incorrect or incomplete; tool version mismatch; input parameters are incorrect.`

### 🚨 「通過」是什麼意思，以及還有兩件事要你自己做

通過代表**用報告列出的積分與種子重算，每個地址的份數與金額跟報告寫的一樣**（舊版抽籤報告則是中獎者與金額一樣）。

報告裡的每一個數字都是報告自己說的——一支驗證工具本來就是拿來檢驗這些說法的。
它會多印兩行，因為那兩件事**它做不到、而你花幾分鐘就做得到**：

```
  seed came from block 900106 (0000...) - check it in a block explorer
  SHA-256 of this file: 34e8b70a... - compare with the digest beside the download link
```

**種子**——去區塊瀏覽器查那個高度，比對雜湊。
種子若不是取自區塊而是被挑出來的，零頭補足給誰就等於直接被指定（舊版抽籤報告則是中獎者被指定），上面算得再對都沒有意義。

**檔案**——活動頁面的「驗證包」區塊、CSV 下載鍵旁邊就寫著官方的 SHA-256
（API 也在 `X-CSV-SHA256` 這個 header 回同一個值）。不同就代表你手上這份不是官方那份，
上面那些輸出描述的是別的文件。

⚠️ 摘要與 CSV 來自同一個回應，所以它擋的是**傳輸途中或第三方轉載的竄改**，
不是後端自己說謊。

### 工具自己檢查的兩個結算區塊

新版報告有兩個高度：`score_block_height`（誰的餘額算數）與 `seed_block_height`（零頭補足的種子；舊版抽籤報告則是誰中獎）。
**兩者必須相差 6 個區塊**，工具會驗這件事。

這不是形式規定：權重在種子區塊出現的六格之前就定案了，所以挖出種子區塊的礦工
**無法預先知道自己的雜湊會派給誰**。距離不對，就代表那場結算沒有照這個規則走。

（v1／v2 報告只有單一結算區塊，沒有這個關係，工具不會要求。）

### 想確認它真的在重算、不只是在比對檔案？

改一個數字再跑一次。把某個參與者的 `holding_score_sat_blocks` 改大，工具會說（新版 `units_v2` 報告）：

```
- holding score for bc1qbbb mismatch: report=100800000000 computed=999900000000
- entitlement_satoshi for bc1qbbb mismatch: report=17821717 computed=63907475
```

舊版抽籤報告則印 `lottery weight mismatch for …` 與 `original_reward_satoshi mismatch for …`。

它報告的是「用你給的輸入重算出來是這個，跟報告寫的不一樣」——一個只做檔案指紋比對的
工具說不出這種話。

### 它會拒絕看不懂的東西

尾端多出來的位元組、不認得的列，都會被拒絕：一個無法解釋自己讀到什麼的工具，
沒有立場說這個檔案沒問題。

用 Excel 開啟再存檔會加上 BOM，那**不影響驗證**——內容沒有被改動。

Exit status is `0` when verification passes and `1` when it does not, so the
tool can be used in a script. A missing `--report` exits `2`, which keeps
"you did not give me a file" distinct from "the file did not verify".

**Always add `--verbose` before drawing any conclusion from a failure.** The
summary above cannot tell the three causes apart; the detail can. In
particular, a line like

```
result_winner row has no original_reward_satoshi column (tool may be older than the report)
```

means this tool is out of date, not that the payout is wrong. Pull the latest
version and run it again.

```
verify-event.exe --report <your-report-file.csv> --verbose
```

## Checking it against a report you trust

One sample report per format is included, plus the version 5 and 6 files the
backend itself wrote — the test suite runs all nine, and so should you:

```
./verify-event --report example-v6.csv       # current: proportional units
./verify-event --report example-backend-v6.csv  # version 6 as the backend writes it
./verify-event --report example-v5.csv       # proportional units, lottery column names
./verify-event --report example-backend-v5.csv  # version 5 as the backend wrote it
./verify-event --report example-v4.csv       # fee includes the OP_RETURN summary
./verify-event --report example-v3.csv       # split score and seed blocks
./verify-event --report example-v2.csv       # fee rate from the node's estimator
./verify-event --report example.csv          # version 1, BTC-Time scoring
./verify-event --report example-legacy.csv   # version 1, pre-BTC-Time balance snapshot
```

All nine should pass. The older seven are the point of the exercise: a tool
that can only check the most recent payout is not much of a check.

If any of them fails, the build is wrong — stop and report it, rather than
concluding anything about your own report.
