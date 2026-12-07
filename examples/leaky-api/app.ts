import { protectResponse, type Authority, type GuardBinding } from '../../packages/adapter/index.js';

export interface LeakyDemoEnv {
  LEAK_FENCE: GuardBinding;
}

interface SyntheticCustomerRow {
  id: string;
  tenant_id: string;
  name: string;
  internal_note: string;
}

const SYNTHETIC_RECORDS: readonly SyntheticCustomerRow[] = [
  {
    id: '1',
    tenant_id: 'synthetic-acme',
    name: 'Synthetic Alice Co',
    internal_note: 'SYNTHETIC_REJECT_MARKER_INTERNAL_1',
  },
  {
    id: '3',
    tenant_id: 'synthetic-acme',
    name: 'Synthetic Acme Other',
    internal_note: 'SYNTHETIC_REJECT_MARKER_INTERNAL_3',
  },
  {
    id: '2',
    tenant_id: 'synthetic-beta',
    name: 'Synthetic Bob Corp',
    internal_note: 'SYNTHETIC_REJECT_MARKER_INTERNAL_2',
  },
];

// Trusted server-side session map. Never build Authority from client headers or returned rows.
const DEMO_SESSIONS: ReadonlyMap<string, Authority> = new Map<string, Authority>([
  [
    'Bearer demo-alice',
    Object.freeze({
      principal: 'sample-alice',
      tenant: 'synthetic-acme',
      permission: 'customer:read',
      record_ids: Object.freeze(['1']),
    }),
  ],
  [
    'Bearer demo-bob',
    Object.freeze({
      principal: 'sample-bob',
      tenant: 'synthetic-beta',
      permission: 'customer:read',
      record_ids: Object.freeze(['2']),
    }),
  ],
]);

function jsonResponse(status: number, value: unknown, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    },
  });
}

function authorizeRequest(request: Request): Authority | null {
  const header = request.headers.get('Authorization') || '';
  return DEMO_SESSIONS.get(header) ?? null;
}

/** Intentionally buggy read handler shared by both /raw and /fenced routes.
 * Demonstrates real-world authorization/projection bugs:
 * - BOLA/IDOR: trusts ?id= without filtering by authority.tenant or authority.record_ids
 * - API3 excessive field: ?include=internal leaks internal_note
 * - Unbounded bulk read: ?mode=bulk ignores max_records limit (returns 5 rows)
 * - Unchecked value content: ?poison_name=1 embeds a secret inside the permitted name column
 */
function buggyCustomersResponse(url: URL, authority: Authority): Response {
  const mode = url.searchParams.get('mode');
  if (mode === 'bulk') {
    const owned = SYNTHETIC_RECORDS.find((r) => r.id === authority.record_ids[0]) ?? SYNTHETIC_RECORDS[0];
    const bulkRows = Array.from({ length: 5 }, () => ({
      id: owned.id,
      tenant_id: owned.tenant_id,
      name: owned.name,
    }));
    return jsonResponse(200, bulkRows);
  }

  const targetId = url.searchParams.get('id') ?? authority.record_ids[0] ?? '1';
  const found = SYNTHETIC_RECORDS.find((r) => r.id === targetId);
  if (!found) {
    return jsonResponse(200, []);
  }

  const includeInternal = url.searchParams.get('include') === 'internal';
  const poisonName = url.searchParams.get('poison_name') === '1';
  const row: Record<string, unknown> = {
    id: found.id,
    tenant_id: found.tenant_id,
    name: poisonName ? `${found.name} (SYNTHETIC_REJECT_MARKER_IN_NAME)` : found.name,
  };
  if (includeInternal) {
    row.internal_note = found.internal_note;
  }
  return jsonResponse(200, [row]);
}

export function createLeakyDemoApp() {
  return {
    async fetch(request: Request, env: LeakyDemoEnv): Promise<Response> {
      if (request.method !== 'GET') {
        return jsonResponse(405, { error: 'method_not_allowed' }, { Allow: 'GET' });
      }
      const url = new URL(request.url);
      const isRaw = url.pathname === '/raw/v1/customers';
      const isFenced = url.pathname === '/fenced/v1/customers';
      if (!isRaw && !isFenced) {
        return jsonResponse(404, { error: 'not_found' });
      }

      const authority = authorizeRequest(request);
      if (!authority) {
        return jsonResponse(401, { error: 'authentication' });
      }

      const rawResponse = buggyCustomersResponse(url, authority);
      if (isRaw) {
        return rawResponse;
      }

      // Same buggy handler output, guarded right before sending via protectResponse.
      return protectResponse(env.LEAK_FENCE, {
        contract: 'demo.customers',
        context: authority,
        response: rawResponse,
      });
    },
  };
}
