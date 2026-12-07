# LeakFence 対比検証デモ（`examples/leaky-api`）

このディレクトリは、**「同じバグ入り API に対して LeakFence を挟まない場合（`/raw`）と挟んだ場合（`/fenced`）で何が起きるか」** を `127.0.0.1` のローカル環境だけで再現・検証する最小サンプルです。

- 通信はすべて `127.0.0.1` のみに限定し、外部ホストや実データは一切使用しません。
- 登場する利用者（`sample-alice`, `sample-bob`）、テナント（`synthetic-acme`, `synthetic-beta`）、レコード、秘密マーカー（`SYNTHETIC_REJECT_MARKER`）はすべて合成データです。
- 認可コンテキスト（`Authority`）は、疑似セッションマップ（`Authorization: Bearer demo-alice` 等）からサーバ側で確定しており、返却データの `rows` やクライアントヘッダーからは生成しません。

## 1 コマンドで対比結果を確認する

リポジトリルートで依存を導入・ビルドしたあと、`demo:diff` を実行してください。
ローカルの Rust/Wasm Worker（Miniflare）と SQLite-backed Durable Object を起動し、全 7 ケースを自動実行して非漏洩アサーションを行います。

```sh
npm ci --ignore-scripts
npm run build
npm run demo:diff
```

文書内の結果表と実測が一致するかを検証するには `--verify-report` を付けます。

```sh
npm run demo:diff -- --verify-report
```

## 手元で `curl` を叩いて試す

常駐サーバモード（`127.0.0.1:8788` 固定）を起動すると、同じバグ入り取得関数に対する `/raw/v1/customers` と `/fenced/v1/customers` を並べて試せます。

```sh
npm run demo:serve
```

起動したら別ターミナルから `sample-alice`（許可対象は `tenant: synthetic-acme`, `id: "1"` のみ）として送信します。

```sh
# なし（Raw）: IDを2へずらすと別テナント Bob の行がそのまま返る
curl -i -H "Authorization: Bearer demo-alice" "http://127.0.0.1:8788/raw/v1/customers?id=2"

# あり（Fenced）: 同じ実装のまま出口で 403 tenant_mismatch により停止
curl -i -H "Authorization: Bearer demo-alice" "http://127.0.0.1:8788/fenced/v1/customers?id=2"
```

## 検証結果表（実測と自動一致検証済み）

下記は `npm run demo:diff -- --verify-report` で自動検証される結果一覧です（すべて `Authorization: Bearer demo-alice` として送信）。

<!-- RESULTS_TABLE:START -->
| ケース | 内容 | LeakFence なし (`/raw`) | LeakFence あり (`/fenced`) | 止めた規則 / 境界 | 再現コマンド (`curl`) |
| --- | --- | --- | --- | --- | --- |
| **OK** | 正常系（本人レコード） | 200（本人行のみ返却） | 200（同一本文を返却） | 許可（id=1, tenant=synthetic-acme, 許可項目のみ） | `curl -sS -H "Authorization: Bearer demo-alice" "http://127.0.0.1:8788/fenced/v1/customers?id=1"` |
| **A1** | BOLA/IDOR（同テナント別ID） | 200（他人の行 id=3 が漏洩） | 403 `object_unauthorized`（本文非返却） | `object_unauthorized`（Authority の `record_ids` 外） | `curl -sS -H "Authorization: Bearer demo-alice" "http://127.0.0.1:8788/fenced/v1/customers?id=3"` |
| **A2** | テナント越境（他テナントID） | 200（別テナント Bob 行が漏洩） | 403 `tenant_mismatch`（本文非返却） | `tenant_mismatch`（Authority の `tenant` 不一致） | `curl -sS -H "Authorization: Bearer demo-alice" "http://127.0.0.1:8788/fenced/v1/customers?id=2"` |
| **B** | 過剰露出（内部列混入） | 200（秘密列 `internal_note` が露出） | 403 `unapproved_field`（本文非返却） | `unapproved_field`（`internal_note` は `fields` 外） | `curl -sS -H "Authorization: Bearer demo-alice" "http://127.0.0.1:8788/fenced/v1/customers?id=1&include=internal"` |
| **C1** | 単一応答の上限超過 | 200（契約上限超の 5 件が流出） | 403 `record_limit`（全体拒否） | `record_limit`（`max_records: 3` に対し 5 件） | `curl -sS -H "Authorization: Bearer demo-alice" "http://127.0.0.1:8788/fenced/v1/customers?mode=bulk"` |
| **E** | 防げない境界（値の中の秘密） | 200（秘密値入り `name` を返却） | 200（通過・仕様上の非対象境界） | 対象外（許可項目 `name` の値の意味は審査しない） | `curl -sS -H "Authorization: Bearer demo-alice" "http://127.0.0.1:8788/fenced/v1/customers?id=1&poison_name=1"` |
| **C2** | 日次取得枠の超過（累積 5 件超） | 200（制限なく何度でも取得可能） | 429 `disclosure_budget`（6 件目で停止） | `disclosure_budget`（SQLite DO `daily_records: 5` 超過） | `for i in 1 2 3 4 5 6; do curl -sS -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer demo-alice" "http://127.0.0.1:8788/fenced/v1/customers?id=1"; done` |
<!-- RESULTS_TABLE:END -->

## 仕組みの要点：なぜ同じバグが止まるのか

[app.ts](app.ts) では、`/raw/v1/customers` と `/fenced/v1/customers` の両方が**まったく同じ認証処理と、まったく同じバグ入り取得関数 `buggyCustomersResponse`** を呼び出しています。
違いは、返却直前に [`protectResponse`](../../packages/adapter/index.ts) を通して [demo.customers](contracts.json) 契約と突き合わせる 1 点だけです。

## 防げないもの（このデモと LeakFence の限界）

LeakFence は「挟むだけですべての漏洩をゼロにする仕組み」ではありません。本デモの **Case E** で示す通り、以下の範囲は保護対象外です。

1. **許可されたフィールドの値に入った秘密（Case E）**: `fields` で許可された `name` 列に `SYNTHETIC_REJECT_MARKER_IN_NAME` が混入した場合、LeakFence は値の意味分類・PII 検出を行わないため `200` で通過させます。
2. **認可結論（`Authority`）そのものの誤り**: サーバ側の認可処理が誤って他人の `record_ids` や広い `tenant` を `Authority` に渡した場合、LeakFence はその範囲を正当とみなして許可します。
3. **保護し忘れルート・迂回経路**: `/raw/v1/customers` のようにガードを通さない別ルート、キャッシュ直返し、例外ハンドラの生返却は防げません。
4. **DB・バックアップ・ログへの直接アクセス**: API 応答の送信前検査であるため、データベースやストレージへの直接侵入・漏洩は対象外です。
5. **検査後の応答改変**: `protectResponse` / `protectJson` が返した `Response` の外側に、呼び出し側で後から任意データや Cookie を足す行為は検査できません。
6. **書き込み・一回消費型処理の副作用**: 応答の送信直前で止めるため、読み取りや更新処理ですでに発生した DB 更新・課金・外部通知などの副作用は取り消せません。
7. **日次取得枠（`daily_records` / `daily_bytes`）の性質**: 本デモの `C2` はローカル SQLite-backed Durable Object による UTC 暦日単位（`principal + tenant + budget_group` ごと）の上限を確認しますが、複数アカウントを使った分散取得、UTC 日付境界をまたぐ短時間での 2 日分取得、通信ロスト後の厳密な消費返還（課金メーター用途）は保証しません。
