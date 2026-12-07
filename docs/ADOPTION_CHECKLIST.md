# 標準 GET 導入・運用・公開チェックリスト（M1〜M3）

この文書は、[マイルストーン](MILESTONES.md) および [実用化の条件](READINESS.md) に沿って、**「実アプリ 1 本への導入（M1）→ 運用・性能・復旧の確認（M2）→ 公開・配布判断（M3）」** を順に進めるための実践チェックリストです。

---

## M1 — 実 GET ルート 1 本の導入・点検キット

### 開始条件
- [ ] 保護対象のアプリと読み取り専用 GET ルート 1 本を選定済み（書き込み・決済・一回消費型 GET・Cookie/任意ヘッダー依存の応答は対象外）
- [ ] 認可の根拠（`principal`, `tenant`, `permission`, `record_ids`）をサーバ側セッション等から独立して取得でき、返却行やクライアントヘッダーから作らないことを確認済み

### 導入手順
1. **契約雛形の作成と診断**:
   ```sh
   cargo run --locked -p leak-fence-cli -- init sample-response.json --contract <app.resource> --permission <scope:read> > contracts.json
   cargo run --locked -p leak-fence-cli -- check contracts.json --explain
   ```
   - `max_records` / `max_bytes` / `daily_records` / `daily_bytes` はサンプル値の仮値ではなく、対象 API の業務量に合わせて調整してください。
2. **アダプタ接続（いずれかを選択）**:
   - **新規／明示分離ルート向け**: [`createProtectedHandler`](../packages/adapter/index.ts) を接続し、認可失敗時に `readJson` を呼ばない構造にする。
   - **既存 `Response` を返すルーター向け**: 認証・認可確定後に、既存の `200 application/json` `Response` を [`protectResponse`](../packages/adapter/index.ts) へ通す（`401`/`403`/`404` 等のアプリ側エラーは `protectResponse` 前に返却）。
3. **非公開 Service Binding 構成**:
   - [導入ガイド](QUICKSTART.md#5-自分の検証環境へ非公開で配置する) のとおり、`workers_dev = false`、`preview_urls = false`、公開 routes なしで配置する。

### M1 受入点検（合成データのみ）
- [ ] 未認証 `401`・権限なし `403`・非 GET `405` でデータ読取りが呼ばれない
- [ ] 他テナント行（`403 tenant_mismatch`）・同テナント別 ID（`403 object_unauthorized`）・未承認列（`403 unapproved_field`）・入れ子（`403 nested_value`）が停止し、本文非返却
- [ ] 単一応答上限（`403 record_limit` / `byte_limit`）および日次枠超過（`429 disclosure_budget`）が機能する
- [ ] 設定不備・`SERVICE_ENABLED=false`・タイムアウト時に元データを返さず `503` で停止する
- [ ] 迂回経路（キャッシュ直返し、別ルート、直接 DB 入口、例外ハンドラの生返却）を列挙し、保護対象外として記録した

---

## M2 — 運用・性能・復旧の確認

- [ ] **全体期限の設定**: `createProtectedHandler` に `totalTimeoutMs` を設定し、`authorize` / `readJson` が `AbortSignal` を受け取って停止時に本文を返さないことを確認
- [ ] **ローカル比較ベンチマーク基準値の取得**:
  ```sh
  npm run bench:local
  ```
  - 最新のローカル workerd 基準値は [ローカル M2 比較ベンチマーク基準値](LOCAL_BENCHMARK_BASELINE.md) を参照（実クラウド地域間遅延の代替ではない）
- [ ] **停止・復旧と枠保持の確認**:
  - 同一 DO namespace・`tenant`・`principal`・`budget_group` で再デプロイ／停止復帰しても消費済み日次枠がリセットされないこと
  - ガード停止時は API 側もメンテナンス `503` とし、元データを直接返さないこと（[運用手順](OPERATIONS.md) 参照）
- [ ] **実クラウド条件の確認（別途承認後）**:
  - 対象リージョン・並行数・試行数・実基盤障害・請求予算と既存 SLO の突合を完了し、結果を記録

---

## M3 — 公開・配布前ゲート（明示承認後のみ実施）

- [ ] `README.md` / `docs/` / `examples/` のコマンドと挙動が一致している（`npm run test:leaky`, `npm run demo:diff -- --verify-report`, `npm run pack:adapter:dry`）
- [ ] `@leak-fence/adapter`（[packages/adapter/package.json](../packages/adapter/package.json)）は開発中 `"private": true` を維持しており、npm 公開・crates.io 公開・GitHub Release・タグ作成は明示承認後に `"private"` 解除を含めて実施する
- [ ] 独立したセキュリティレビューと本番採用可否の責任者承認が完了している
- [ ] [THREAT_MODEL.md](THREAT_MODEL.md) の非対象領域（許可項目値内の秘密、認可層侵害、DB 直接アクセス、書き込み副作用）を外部向け案内にも明記している
