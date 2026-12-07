# `@leak-fence/adapter`

TypeScript helpers (`createProtectedHandler`, `protectResponse`, `protectJson`) for calling a private LeakFence Worker over a Cloudflare Service Binding.

- Currently marked `"private": true` while LeakFence is in pre-release development (see [docs/MILESTONES.md](../../docs/MILESTONES.md) M3 before public npm release).
- Zero runtime dependencies. Uses Web Standard `Request` / `Response` / `AbortController` APIs.
