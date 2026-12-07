/** Trusted server integration only. Never build this context from client headers
 * or derive record_ids from the unfiltered response being checked.
 * Select contract from the server's route configuration, not client input.
 */
export interface Authority {
  readonly principal: string;
  readonly tenant: string;
  readonly permission: string;
  readonly record_ids: readonly string[];
}

export interface DisclosureRequest {
  contract: string;
  context: Authority;
  response_body: string;
}

export interface ProtectedResponseRequest {
  contract: string;
  context: Authority;
  response: Response;
}

export interface GuardBinding {
  fetch(request: Request): Promise<Response>;
}

const MAX_RESPONSE_BYTES = 262_144;

function isJsonContentType(contentType: string | null): boolean {
  if (!contentType) return false;
  const mediaType = contentType.split(';', 1)[0]?.trim().toLowerCase();
  return mediaType === 'application/json';
}

async function readBoundedBytes(response: Response, limit: number): Promise<Uint8Array | null> {
  if (!response.body) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (total + value.byteLength > limit) {
        // Do not await tee branch cancellation, which stalls if a cloned peer remains unread.
        void reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

/** Wrap an existing 200 application/json Response through LeakFence.
 * Non-200, compressed, non-JSON, already-consumed, or unreadable responses fail closed
 * without forwarding the original Response body or headers.
 * Handle explicit application errors (e.g. 401/403/404) before calling protectResponse.
 */
export async function protectResponse(
  binding: GuardBinding,
  request: ProtectedResponseRequest,
): Promise<Response> {
  try {
    if (!request || typeof request !== 'object' || !validId(request.contract)) {
      return stop(503, 'integration_unavailable');
    }
    const authority = snapshot(request.context);
    if (!binding || typeof binding.fetch !== 'function') {
      return stop(503, 'guard_unavailable');
    }
    const res = request.response;
    if (!(res instanceof Response) || res.bodyUsed || res.status !== 200) {
      return stop(503, 'integration_unavailable');
    }
    if (res.headers.get('Content-Encoding') !== null || !isJsonContentType(res.headers.get('Content-Type'))) {
      return stop(503, 'integration_unavailable');
    }
    const bytes = await readBoundedBytes(res, MAX_RESPONSE_BYTES);
    if (bytes === null) {
      return stop(403, 'byte_limit');
    }
    let body: string;
    try {
      body = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
      return stop(403, 'invalid_json');
    }
    return await protectJson(binding, {
      contract: request.contract,
      context: authority,
      response_body: body,
    });
  } catch {
    return stop(503, 'integration_unavailable');
  }
}

export interface ProtectOptions {
  signal?: AbortSignal;
}
/** Return this Response directly. An exception never falls back to the original data.
 * The guard is a PRIVATE Worker Service Binding in the caller's account.
 */
export async function protectJson(
  binding: GuardBinding,
  disclosure: DisclosureRequest,
  options?: ProtectOptions,
): Promise<Response> {
  const outerSignal = options?.signal;
  if (outerSignal?.aborted) {
    return stop(503, 'guard_unavailable');
  }
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const onOuterAbort = () => controller.abort();
  let onDeadlineAbort: (() => void) | undefined;
  outerSignal?.addEventListener('abort', onOuterAbort, { once: true });
  try {
    const deadline = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Error('guard_timeout'));
      }, 6000);
      if (outerSignal) {
        onDeadlineAbort = () => reject(new Error('outer_timeout'));
        outerSignal.addEventListener('abort', onDeadlineAbort, { once: true });
      }
    });
    const response = binding.fetch(new Request('https://leak-fence.internal/v1/protect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(disclosure),
      signal: controller.signal,
    }));
    // The deadline also settles our return value if a binding ignores abort.
    return await Promise.race([response, deadline]);
  } catch {
    return stop(503, 'guard_unavailable');
  } finally {
    clearTimeout(timer);
    outerSignal?.removeEventListener('abort', onOuterAbort);
    if (onDeadlineAbort) outerSignal?.removeEventListener('abort', onDeadlineAbort);
  }
}

function stop(status: number, error: string): Response {
  return new Response(JSON.stringify({ error }), { status, headers: {
    'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
    ...(status === 405 ? { Allow: 'GET' } : {}),
  } });
}

export type AuthorizationDecision =
  | { kind: 'allow'; context: Authority }
  | { kind: 'unauthenticated' }
  | { kind: 'deny' };

export interface ProtectedReadOptions<Env> {
  /** Constant from the server's route configuration. */
  contract: string;
  /** Optional end-to-end deadline (ms, 1..60000) covering authorize, readJson, and guard. */
  totalTimeoutMs?: number;
  binding(env: Env): GuardBinding;
  /** Existing authentication AND object authorization. No data reads on denial. */
  authorize(request: Request, env: Env, signal?: AbortSignal): Promise<AuthorizationDecision>;
  /** Read-only operation returning serialized JSON, never an HTTP Response. */
  readJson(request: Request, env: Env, authority: Authority, signal?: AbortSignal): Promise<string>;
}

const encoder = new TextEncoder();
function validId(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= 128
    && encoder.encode(value).byteLength <= 128 && !/\p{Cc}/u.test(value);
}

function snapshot(context: Authority): Authority {
  if (!context || !validId(context.principal) || !validId(context.tenant) || !validId(context.permission)
    || !Array.isArray(context.record_ids) || context.record_ids.length > 1000) throw new Error('invalid_authority');
  const ids = [...context.record_ids];
  if (!ids.every(validId)) throw new Error('invalid_authority');
  return Object.freeze({
    principal: context.principal, tenant: context.tenant, permission: context.permission,
    record_ids: Object.freeze(ids),
  });
}

/** Bind this handler to one GET route and return its Response directly.
 * Authorization completes before reading. Errors never return the source body.
 * This does not discover bypass routes or validate your authorization rules.
 */
export function createProtectedHandler<Env>(options: ProtectedReadOptions<Env>):
  (request: Request, env: Env) => Promise<Response> {
  const { contract, totalTimeoutMs, binding, authorize, readJson } = options;
  return async (request, env) => {
    if (request.method !== 'GET') return stop(405, 'method_not_allowed');
    if (
      totalTimeoutMs !== undefined
      && (!Number.isInteger(totalTimeoutMs) || totalTimeoutMs < 1 || totalTimeoutMs > 60_000)
    ) {
      return stop(503, 'integration_unavailable');
    }
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const run = async (): Promise<Response> => {
      if (!validId(contract)) return stop(503, 'integration_unavailable');
      const decision = await authorize(request, env, controller.signal);
      if (controller.signal.aborted) return stop(503, 'integration_unavailable');
      if (!decision || typeof decision !== 'object') return stop(503, 'integration_unavailable');
      switch (decision.kind) {
        case 'unauthenticated': return stop(401, 'authentication');
        case 'deny': return stop(403, 'unauthorized');
        case 'allow': break;
        default: return stop(503, 'integration_unavailable');
      }
      // Copy and freeze the authorization result before the application read.
      // Mutating a shared ID array during readJson must not expand authority.
      const authority = snapshot(decision.context);
      const guard = binding(env);
      if (!guard || typeof guard.fetch !== 'function') return stop(503, 'guard_unavailable');
      const body = await readJson(request, env, authority, controller.signal);
      if (controller.signal.aborted) return stop(503, 'integration_unavailable');
      if (typeof body !== 'string') return stop(503, 'integration_unavailable');
      return await protectJson(guard, { contract, context: authority, response_body: body }, {
        signal: controller.signal,
      });
    };

    try {
      if (totalTimeoutMs === undefined) {
        return await run();
      }
      const deadline = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          controller.abort();
          reject(new Error('total_timeout'));
        }, totalTimeoutMs);
      });
      return await Promise.race([run(), deadline]);
    } catch {
      return stop(503, 'integration_unavailable');
    } finally {
      clearTimeout(timer);
    }
  };
}
