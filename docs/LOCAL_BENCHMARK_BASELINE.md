# ローカル M2 比較ベンチマーク基準値

同条件（同一の `127.0.0.1` HTTP サーバ、同一の合成データ取得処理、ウォームアップ 10 回除外、試行数 `n = 100`）で、`/raw/v1/customers`（保護なし）と `/fenced/v1/customers`（`protectResponse` + ローカル Rust/Wasm Worker + SQLite Durable Object）を比較計測した結果です。

> [!NOTE]
> これは **ローカル Miniflare / workerd 環境（`darwin/arm64`, Node `v26.13.1`）での基準値** です。試行数 100 件の最大値を `p99` とは呼びません。実 Cloudflare 環境での地域間レイテンシや本番 SLO・課金原価の代替にはなりません（[MILESTONES.md](MILESTONES.md) M2 参照）。

## 計測結果（`npm run bench:local`）

| 条件 | 試行数 `n` | Raw p50 | Fenced p50 (差分) | Raw p95 | Fenced p95 (差分) | Fenced max |
| --- | --- | --- | --- | --- | --- | --- |
| 逐次 (`concurrency = 1`) | 100 | 0.22 ms | 1.59 ms (+1.37 ms) | 0.38 ms | 2.55 ms (+2.17 ms) | 4.58 ms |
| 並行 (`concurrency = 10`) | 100 | 1.26 ms | 5.98 ms (+4.72 ms) | 2.65 ms | 9.72 ms (+7.07 ms) | 10.03 ms |

- **再起動後の累積枠保持**: `quotaPersistedAfterRestart = true`（ウォームアップ 10 + 逐次 100 + 並行 100 = 210 件消費後、Miniflare を停止・同一永続ディレクトリで再起動し、上限 211 設定で 1 件許可・次要求で `429 disclosure_budget` を確認）
- 途中結果・生ログは実行時に `.local/bench-local-*.json` へ保存されます（Git 管理外）。
