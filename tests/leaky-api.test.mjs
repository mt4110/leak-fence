import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  SCENARIOS,
  renderMarkdownTable,
  runDiffComparison,
  startLeakyServer,
} from '../examples/leaky-api/runner.mjs';

test('unauthenticated, non-GET, and unknown-route requests fail closed before reading', async () => {
  const srv = await startLeakyServer({ port: 0 });
  try {
    for (const path of ['/raw/v1/customers?id=1', '/fenced/v1/customers?id=1']) {
      const unauth = await fetch(`${srv.baseUrl}${path}`);
      assert.equal(unauth.status, 401);
      const body = await unauth.text();
      assert.ok(!body.includes('Synthetic'));
      assert.ok(!body.includes('SYNTHETIC_REJECT_MARKER'));
    }

    const postRes = await fetch(`${srv.baseUrl}/fenced/v1/customers?id=1`, {
      method: 'POST',
      headers: { Authorization: 'Bearer demo-alice' },
    });
    assert.equal(postRes.status, 405);
    assert.equal(postRes.headers.get('allow'), 'GET');

    const missing = await fetch(`${srv.baseUrl}/unknown`, {
      headers: { Authorization: 'Bearer demo-alice' },
    });
    assert.equal(missing.status, 404);
  } finally {
    await srv.close();
  }
});

test('leaky-api comparison reproduces all 7 raw vs fenced scenarios and matches README table', async () => {
  const results = await runDiffComparison();
  assert.equal(results.length, SCENARIOS.length);

  const readme = readFileSync(new URL('../examples/leaky-api/README.md', import.meta.url), 'utf8');
  const startMarker = '<!-- RESULTS_TABLE:START -->';
  const endMarker = '<!-- RESULTS_TABLE:END -->';
  const start = readme.indexOf(startMarker);
  const end = readme.indexOf(endMarker);
  assert.ok(start !== -1 && end > start, 'README must contain RESULTS_TABLE markers');

  const actualBlock = readme.slice(start + startMarker.length, end).trim();
  const expectedBlock = renderMarkdownTable(results).trim();
  assert.equal(actualBlock, expectedBlock);
});
