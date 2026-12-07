import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createLeakyDemoApp } from '../../.local/leaky-js/examples/leaky-api/app.js';
import { runtime, newState } from '../../tests/runtime.mjs';

const CONTRACTS_PATH = new URL('./contracts.json', import.meta.url);
const README_PATH = new URL('./README.md', import.meta.url);
const MARKER_START = '<!-- RESULTS_TABLE:START -->';
const MARKER_END = '<!-- RESULTS_TABLE:END -->';
const AUTH_HEADER = { Authorization: 'Bearer demo-alice' };

export const SCENARIOS = [
  {
    id: 'OK',
    label: '正常系（本人レコード）',
    query: '?id=1',
    repeatFenced: 1,
    expectedRawStatus: 200,
    expectedFencedStatus: 200,
    expectedFencedError: null,
    rule: '許可（id=1, tenant=synthetic-acme, 許可項目のみ）',
    rawSummary: '200（本人行のみ返却）',
    fencedSummary: '200（同一本文を返却）',
  },
  {
    id: 'A1',
    label: 'BOLA/IDOR（同テナント別ID）',
    query: '?id=3',
    repeatFenced: 1,
    expectedRawStatus: 200,
    expectedFencedStatus: 403,
    expectedFencedError: 'object_unauthorized',
    rule: '`object_unauthorized`（Authority の `record_ids` 外）',
    rawSummary: '200（他人の行 id=3 が漏洩）',
    fencedSummary: '403 `object_unauthorized`（本文非返却）',
  },
  {
    id: 'A2',
    label: 'テナント越境（他テナントID）',
    query: '?id=2',
    repeatFenced: 1,
    expectedRawStatus: 200,
    expectedFencedStatus: 403,
    expectedFencedError: 'tenant_mismatch',
    rule: '`tenant_mismatch`（Authority の `tenant` 不一致）',
    rawSummary: '200（別テナント Bob 行が漏洩）',
    fencedSummary: '403 `tenant_mismatch`（本文非返却）',
  },
  {
    id: 'B',
    label: '過剰露出（内部列混入）',
    query: '?id=1&include=internal',
    repeatFenced: 1,
    expectedRawStatus: 200,
    expectedFencedStatus: 403,
    expectedFencedError: 'unapproved_field',
    rule: '`unapproved_field`（`internal_note` は `fields` 外）',
    rawSummary: '200（秘密列 `internal_note` が露出）',
    fencedSummary: '403 `unapproved_field`（本文非返却）',
  },
  {
    id: 'C1',
    label: '単一応答の上限超過',
    query: '?mode=bulk',
    repeatFenced: 1,
    expectedRawStatus: 200,
    expectedFencedStatus: 403,
    expectedFencedError: 'record_limit',
    rule: '`record_limit`（`max_records: 3` に対し 5 件）',
    rawSummary: '200（契約上限超の 5 件が流出）',
    fencedSummary: '403 `record_limit`（全体拒否）',
  },
  {
    id: 'E',
    label: '防げない境界（値の中の秘密）',
    query: '?id=1&poison_name=1',
    repeatFenced: 1,
    expectedRawStatus: 200,
    expectedFencedStatus: 200,
    expectedFencedError: null,
    rule: '対象外（許可項目 `name` の値の意味は審査しない）',
    rawSummary: '200（秘密値入り `name` を返却）',
    fencedSummary: '200（通過・仕様上の非対象境界）',
  },
  {
    id: 'C2',
    label: '日次取得枠の超過（累積 5 件超）',
    query: '?id=1',
    repeatFenced: 4,
    expectedRawStatus: 200,
    expectedFencedStatus: 429,
    expectedFencedError: 'disclosure_budget',
    rule: '`disclosure_budget`（SQLite DO `daily_records: 5` 超過）',
    rawSummary: '200（制限なく何度でも取得可能）',
    fencedSummary: '429 `disclosure_budget`（6 件目で停止）',
  },
];

function buildBinding(mf) {
  return {
    async fetch(req) {
      return mf.dispatchFetch(req.url, {
        method: req.method,
        headers: req.headers,
        body: await req.text(),
      });
    },
  };
}

export async function startLeakyServer({ port = 0, policies, state } = {}) {
  const contracts = policies ?? JSON.parse(readFileSync(CONTRACTS_PATH, 'utf8'));
  const mf = runtime({ state: state ?? newState(), policies: contracts });
  const app = createLeakyDemoApp();
  const env = { LEAK_FENCE: buildBinding(mf) };

  const server = http.createServer(async (req, res) => {
    try {
      const address = server.address();
      const boundPort = typeof address === 'object' && address ? address.port : port;
      const url = new URL(req.url || '/', `http://127.0.0.1:${boundPort}`);
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers.set(k, v);
        else if (Array.isArray(v)) headers.set(k, v.join(', '));
      }
      const webReq = new Request(url, { method: req.method || 'GET', headers });
      const webRes = await app.fetch(webReq, env);
      const outHeaders = {};
      webRes.headers.forEach((v, k) => {
        outHeaders[k] = v;
      });
      res.writeHead(webRes.status, outHeaders);
      const buf = Buffer.from(await webRes.arrayBuffer());
      res.end(buf);
    } catch {
      res.writeHead(503, {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end('{"error":"server_unavailable"}');
    }
  });

  await new Promise((resolveStart, rejectStart) => {
    server.once('error', rejectStart);
    server.listen(port, '127.0.0.1', resolveStart);
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  const baseUrl = `http://127.0.0.1:${actualPort}`;

  return {
    baseUrl,
    port: actualPort,
    async close() {
      await new Promise((resolveClose) => server.close(resolveClose));
      await mf.dispose();
    },
  };
}

function assertSafeRejection(res, text, expectedStatus, expectedError) {
  assert.equal(res.status, expectedStatus);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.ok(!text.includes('SYNTHETIC_REJECT_MARKER'), 'rejection leaked marker');
  assert.ok(!text.includes('Bob'), 'rejection leaked foreign customer name');
  assert.ok(!text.includes('Acme Other'), 'rejection leaked unauthorized customer name');
  const parsed = JSON.parse(text);
  assert.deepEqual(parsed, { error: expectedError });
}

export async function runDiffComparison() {
  const srv = await startLeakyServer({ port: 0 });
  const results = [];
  try {
    for (const sc of SCENARIOS) {
      const rawRes = await fetch(`${srv.baseUrl}/raw/v1/customers${sc.query}`, { headers: AUTH_HEADER });
      const rawText = await rawRes.text();
      assert.equal(rawRes.status, sc.expectedRawStatus, `${sc.id} raw status mismatch`);

      let fencedRes;
      let fencedText = '';
      for (let i = 0; i < sc.repeatFenced; i++) {
        fencedRes = await fetch(`${srv.baseUrl}/fenced/v1/customers${sc.query}`, { headers: AUTH_HEADER });
        fencedText = await fencedRes.text();
        if (i < sc.repeatFenced - 1) {
          assert.equal(fencedRes.status, 200, `${sc.id} warmup #${i + 1} should succeed before quota hit`);
        }
      }

      if (sc.expectedFencedError) {
        assertSafeRejection(fencedRes, fencedText, sc.expectedFencedStatus, sc.expectedFencedError);
      } else {
        assert.equal(fencedRes.status, sc.expectedFencedStatus, `${sc.id} fenced status mismatch`);
        assert.equal(fencedText, rawText, `${sc.id} allowed body should match raw body`);
      }

      results.push({
        ...sc,
        actualRawStatus: rawRes.status,
        actualFencedStatus: fencedRes.status,
        actualFencedError: sc.expectedFencedError,
      });
    }
  } finally {
    await srv.close();
  }
  return results;
}

export function renderMarkdownTable(results) {
  const lines = [
    '| ケース | 内容 | LeakFence なし (`/raw`) | LeakFence あり (`/fenced`) | 止めた規則 / 境界 | 再現コマンド (`curl`) |',
    '| --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of results) {
    const baseCurl = r.repeatFenced > 1
      ? `for i in 1 2 3 4 5 6; do curl -sS -o /dev/null -w "%{http_code}\\n" -H "Authorization: Bearer demo-alice" "http://127.0.0.1:8788/fenced/v1/customers${r.query}"; done`
      : `curl -sS -H "Authorization: Bearer demo-alice" "http://127.0.0.1:8788/fenced/v1/customers${r.query}"`;
    lines.push(
      `| **${r.id}** | ${r.label} | ${r.rawSummary} | ${r.fencedSummary} | ${r.rule} | \`${baseCurl}\` |`,
    );
  }
  return lines.join('\n');
}

function printTerminalSummary(results) {
  console.log('\nLeakFence 合成API 対比デモ（127.0.0.1 / 同一バグ実装に対する有無の比較）\n');
  for (const r of results) {
    const badge = r.expectedFencedError
      ? `\x1b[32mBLOCKED ${r.actualFencedStatus} (${r.actualFencedError})\x1b[0m`
      : r.id === 'E'
        ? `\x1b[33mPASS ${r.actualFencedStatus} (境界対象外)\x1b[0m`
        : `\x1b[36mALLOW ${r.actualFencedStatus}\x1b[0m`;
    console.log(
      `[${r.id.padEnd(2)}] ${r.label.padEnd(28)} | raw: ${r.actualRawStatus} -> fenced: ${badge}`,
    );
  }
  console.log('\nすべての期待動作と非漏洩アサーション（拒否本文に機密マーカー非含有）を確認しました。\n');
}

function updateOrVerifyReadme(tableMd, { write, verify }) {
  const readmePath = resolve(fileURLToPath(README_PATH));
  const content = readFileSync(readmePath, 'utf8');
  const startIdx = content.indexOf(MARKER_START);
  const endIdx = content.indexOf(MARKER_END);
  if (startIdx === -1 || endIdx === -1 || endIdx <= startIdx) {
    throw new Error('README.md に RESULTS_TABLE マーカーが見つかりません');
  }
  const before = content.slice(0, startIdx + MARKER_START.length);
  const currentBlock = content.slice(startIdx + MARKER_START.length, endIdx).trim();
  const after = content.slice(endIdx);
  if (write) {
    writeFileSync(readmePath, `${before}\n${tableMd}\n${after}`);
    console.log('examples/leaky-api/README.md の結果表を実測結果で更新しました。');
  }
  if (verify) {
    assert.equal(currentBlock, tableMd.trim(), 'examples/leaky-api/README.md の結果表が実測結果と一致しません');
    console.log('examples/leaky-api/README.md の結果表と実測結果の一致を確認しました ✓');
  }
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];
  if (cmd === 'diff') {
    const write = args.includes('--write-report');
    const verify = args.includes('--verify-report');
    const results = await runDiffComparison();
    printTerminalSummary(results);
    const tableMd = renderMarkdownTable(results);
    if (write || verify) {
      updateOrVerifyReadme(tableMd, { write, verify });
    }
    return;
  }

  if (cmd === 'serve') {
    const rawPort = process.env.LEAK_FENCE_DEMO_PORT ?? '8788';
    const port = Number(rawPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('LEAK_FENCE_DEMO_PORT must be 1..65535');
    }
    const srv = await startLeakyServer({ port });
    console.log(`LeakFence 対比デモサーバを ${srv.baseUrl} で待受中です（127.0.0.1 専用）。\n`);
    console.log('そのまま試せる curl 例（sample-alice として送信）:');
    console.log(`  # 1. 正常系 (Fenced -> 200)`);
    console.log(`  curl -i -H "Authorization: Bearer demo-alice" "${srv.baseUrl}/fenced/v1/customers?id=1"`);
    console.log(`  # 2. 他テナントID指定 A2 (Raw -> 200 漏洩 / Fenced -> 403 tenant_mismatch)`);
    console.log(`  curl -i -H "Authorization: Bearer demo-alice" "${srv.baseUrl}/raw/v1/customers?id=2"`);
    console.log(`  curl -i -H "Authorization: Bearer demo-alice" "${srv.baseUrl}/fenced/v1/customers?id=2"`);
    console.log(`  # 3. 内部列混入 B (Raw -> 200 漏洩 / Fenced -> 403 unapproved_field)`);
    console.log(`  curl -i -H "Authorization: Bearer demo-alice" "${srv.baseUrl}/raw/v1/customers?id=1&include=internal"`);
    console.log(`  curl -i -H "Authorization: Bearer demo-alice" "${srv.baseUrl}/fenced/v1/customers?id=1&include=internal"`);
    console.log('\n停止するには Ctrl+C を押してください。');

    const shutdown = async () => {
      await srv.close();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  console.error('Usage: node examples/leaky-api/runner.mjs <diff [--write-report|--verify-report] | serve>');
  process.exit(1);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
