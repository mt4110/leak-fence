import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { startLeakyServer } from '../examples/leaky-api/runner.mjs';
import { newState } from '../tests/runtime.mjs';

const AUTH_HEADER = { Authorization: 'Bearer demo-alice' };
const BASELINE_PATH = new URL('../docs/LOCAL_BENCHMARK_BASELINE.md', import.meta.url);
const CONTRACTS = JSON.parse(readFileSync(new URL('../examples/leaky-api/contracts.json', import.meta.url), 'utf8'));

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[idx];
}

function summarize(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const round = (n) => Number(n.toFixed(2));
  return {
    n: sorted.length,
    minMs: round(sorted[0]),
    p50Ms: round(percentile(sorted, 50)),
    p95Ms: round(percentile(sorted, 95)),
    maxMs: round(sorted[sorted.length - 1]),
    meanMs: round(sum / sorted.length),
  };
}

async function measureEndpoint(url, { iterations, concurrency, expectedBody }) {
  const lat = [];
  let cursor = 0;

  async function worker() {
    while (true) {
      const idx = cursor++;
      if (idx >= iterations) break;
      const start = performance.now();
      const res = await fetch(url, { headers: AUTH_HEADER });
      const text = await res.text();
      const dur = performance.now() - start;
      assert.equal(res.status, 200);
      if (expectedBody !== undefined) {
        assert.equal(text, expectedBody);
      }
      lat.push(dur);
    }
  }

  const wallStart = performance.now();
  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  const totalWallMs = Number((performance.now() - wallStart).toFixed(2));
  return { ...summarize(lat), totalWallMs };
}

async function runBenchmark() {
  const stateDir = newState();
  const benchLimit = 1_000;
  const benchPolicies = [{
    ...CONTRACTS[0],
    daily_records: benchLimit,
    daily_bytes: 1_000_000,
  }];

  mkdirSync('.local', { recursive: true });
  const partialPath = resolve(`.local/bench-local-${Date.now()}.json`);

  const srv1 = await startLeakyServer({ port: 0, policies: benchPolicies, state: stateDir });
  let sequentialRaw;
  let sequentialFenced;
  let concurrentRaw;
  let concurrentFenced;
  let quotaPersistedAfterRestart = false;

  try {
    const rawUrl = `${srv1.baseUrl}/raw/v1/customers?id=1`;
    const fencedUrl = `${srv1.baseUrl}/fenced/v1/customers?id=1`;
    const baselineBody = await (await fetch(rawUrl, { headers: AUTH_HEADER })).text();

    // Warmup (10 requests each, excluded from statistics)
    await measureEndpoint(rawUrl, { iterations: 10, concurrency: 1, expectedBody: baselineBody });
    await measureEndpoint(fencedUrl, { iterations: 10, concurrency: 1, expectedBody: baselineBody });

    sequentialRaw = await measureEndpoint(rawUrl, { iterations: 100, concurrency: 1, expectedBody: baselineBody });
    sequentialFenced = await measureEndpoint(fencedUrl, { iterations: 100, concurrency: 1, expectedBody: baselineBody });
    writeFileSync(partialPath, JSON.stringify({ stage: 'sequential', sequentialRaw, sequentialFenced }, null, 2));

    concurrentRaw = await measureEndpoint(rawUrl, { iterations: 100, concurrency: 10, expectedBody: baselineBody });
    concurrentFenced = await measureEndpoint(fencedUrl, { iterations: 100, concurrency: 10, expectedBody: baselineBody });
    writeFileSync(partialPath, JSON.stringify({
      stage: 'concurrent',
      sequentialRaw,
      sequentialFenced,
      concurrentRaw,
      concurrentFenced,
    }, null, 2));
  } finally {
    await srv1.close();
  }

  // Restart with the exact same Durable Object stateDir and verify consumed quota (210) persisted.
  // Allow 1 more request (limit = 211), then confirm the next hits 429 disclosure_budget.
  const srv2 = await startLeakyServer({
    port: 0,
    policies: [{ ...CONTRACTS[0], daily_records: 211, daily_bytes: 1_000_000 }],
    state: stateDir,
  });
  try {
    const fencedUrl = `${srv2.baseUrl}/fenced/v1/customers?id=1`;
    const resAllow = await fetch(fencedUrl, { headers: AUTH_HEADER });
    assert.equal(resAllow.status, 200);
    const resDeny = await fetch(fencedUrl, { headers: AUTH_HEADER });
    assert.equal(resDeny.status, 429);
    const bodyDeny = await resDeny.json();
    assert.equal(bodyDeny.error, 'disclosure_budget');
    quotaPersistedAfterRestart = true;
  } finally {
    await srv2.close();
  }

  const report = {
    nodeVersion: process.version,
    platform: `${process.platform}/${process.arch}`,
    sequentialRaw,
    sequentialFenced,
    concurrentRaw,
    concurrentFenced,
    quotaPersistedAfterRestart,
    partialPath,
  };
  writeFileSync(partialPath, JSON.stringify(report, null, 2));
  return report;
}

function renderBaselineDoc(report) {
  const row = (label, raw, fenced) => {
    const deltaP50 = (fenced.p50Ms - raw.p50Ms).toFixed(2);
    const deltaP95 = (fenced.p95Ms - raw.p95Ms).toFixed(2);
    return `| ${label} | ${raw.n} | ${raw.p50Ms} ms | ${fenced.p50Ms} ms (+${deltaP50} ms) | ${raw.p95Ms} ms | ${fenced.p95Ms} ms (+${deltaP95} ms) | ${fenced.maxMs} ms |`;
  };
  return `# ローカル M2 比較ベンチマーク基準値

同条件（同一の \`127.0.0.1\` HTTP サーバ、同一の合成データ取得処理、ウォームアップ 10 回除外、試行数 \`n = 100\`）で、\`/raw/v1/customers\`（保護なし）と \`/fenced/v1/customers\`（\`protectResponse\` + ローカル Rust/Wasm Worker + SQLite Durable Object）を比較計測した結果です。

> [!NOTE]
> これは **ローカル Miniflare / workerd 環境（\`${report.platform}\`, Node \`${report.nodeVersion}\`）での基準値** です。試行数 100 件の最大値を \`p99\` とは呼びません。実 Cloudflare 環境での地域間レイテンシや本番 SLO・課金原価の代替にはなりません（[MILESTONES.md](MILESTONES.md) M2 参照）。

## 計測結果（\`npm run bench:local\`）

| 条件 | 試行数 \`n\` | Raw p50 | Fenced p50 (差分) | Raw p95 | Fenced p95 (差分) | Fenced max |
| --- | --- | --- | --- | --- | --- | --- |
${row('逐次 (`concurrency = 1`)', report.sequentialRaw, report.sequentialFenced)}
${row('並行 (`concurrency = 10`)', report.concurrentRaw, report.concurrentFenced)}

- **再起動後の累積枠保持**: \`quotaPersistedAfterRestart = ${report.quotaPersistedAfterRestart}\`（ウォームアップ 10 + 逐次 100 + 並行 100 = 210 件消費後、Miniflare を停止・同一永続ディレクトリで再起動し、上限 211 設定で 1 件許可・次要求で \`429 disclosure_budget\` を確認）
- 途中結果・生ログは実行時に \`.local/bench-local-*.json\` へ保存されます（Git 管理外）。
`;
}

const args = process.argv.slice(2);
const report = await runBenchmark();
console.log(JSON.stringify({
  sequentialRaw: report.sequentialRaw,
  sequentialFenced: report.sequentialFenced,
  concurrentRaw: report.concurrentRaw,
  concurrentFenced: report.concurrentFenced,
  quotaPersistedAfterRestart: report.quotaPersistedAfterRestart,
}, null, 2));

if (args.includes('--write-baseline')) {
  writeFileSync(BASELINE_PATH, renderBaselineDoc(report));
  console.log('docs/LOCAL_BENCHMARK_BASELINE.md を更新しました。');
}
