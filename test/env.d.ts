/// <reference types="@cloudflare/vitest-pool-workers/types" />

// The bindings the suite sees: the Worker's `Env` (src/env.ts) plus the
// migrations vitest.config.ts passes in. vitest-pool-workers types
// `cloudflare:test`'s `env` as the global `Cloudflare.Env`, so the
// augmentation goes there.
declare namespace Cloudflare {
  interface Env {
    BLOBS: R2Bucket;
    DB: D1Database;
    SETUP_CODE?: string;
    TEST_MIGRATIONS: import("cloudflare:test").D1Migration[];
  }
}
