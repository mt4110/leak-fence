# Changelog

## [0.1.2] - 2026-12-07

### Added
- `examples/leaky-api/` に「LeakFence なし (`/raw`) / あり (`/fenced`)」を同一バグ実装で比較する 127.0.0.1 対比デモ（`npm run demo:diff`, `npm run demo:serve`, `npm run test:leaky`）を追加。
- `packages/adapter/index.ts` に既存の 200 JSON `Response` を安全にラップする `protectResponse` と、`createProtectedHandler` の全体期限 `totalTimeoutMs`（`AbortSignal` 伝播）を追加。
- `packages/adapter/` に配布前パッケージ構成（`package.json`, `tsconfig.json`, `npm run pack:adapter:dry`、`private: true` 維持）を追加。
- `crates/cli` に `check --explain`（値を露出しない設定診断）と `init`（平坦サンプル JSON からの契約雛形生成）を追加。
- `scripts/bench-local.mjs`（`npm run bench:local`）、`docs/LOCAL_BENCHMARK_BASELINE.md`、`docs/ADOPTION_CHECKLIST.md`（M1〜M3 点検手順）を追加。

### Fixed
- `wrangler` を `4.171.0`、`miniflare` を `5.20261201.0-beta` へ更新し、間接依存 `ws` を `8.23.1` へ引き上げて `GHSA-37g9-w4hg-h9qr`（`npm audit` / OSV `osv-dependencies`）を解消。
- `dependabot-auto-merge.yml` を `pull_request_target` から `workflow_run`（CI 完了後、PR 本文・コミット署名検証のうえ `semver-minor` / `semver-patch` を `--auto` マージ）へ移行し、公開リポジトリのデフォルトポリシーによる `startup_failure` を解消。
- `docs/OPERATIONS.md` の Miniflare / Wrangler バージョン記載を更新。

## [0.1.1] - 2026-11-23

- 初期公開ソースプレリリース（`leak-fence-core`, `leak-fence-cli`, `leak-fence-worker`, TypeScript アダプタ）。
- ZT Gateway 要約API検証の統合、標準GET導入契約（M0〜M3）、OSV依存検査を追加。
