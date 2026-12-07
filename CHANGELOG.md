# Changelog

## [Unreleased]

### Fixed
- `wrangler` を `4.171.0`、`miniflare` を `5.20261201.0-beta` へ更新し、間接依存 `ws` を `8.23.1` へ引き上げて `GHSA-37g9-w4hg-h9qr`（`npm audit` / OSV `osv-dependencies`）を解消。
- `docs/OPERATIONS.md` の Miniflare / Wrangler バージョン記載を更新。

## [0.1.1] - 2026-11-23

- 初期公開ソースプレリリース（`leak-fence-core`, `leak-fence-cli`, `leak-fence-worker`, TypeScript アダプタ）。
- ZT Gateway 要約API検証の統合、標準GET導入契約（M0〜M3）、OSV依存検査を追加。
