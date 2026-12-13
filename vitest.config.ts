// Vitest harness for @cloudflare/vitest-pool-workers 0.23: the suite runs
// inside workerd, against a real (Miniflare-simulated) R2 bucket and D1
// database, the bindings in wrangler.toml. test/setup.ts applies migrations/
// and empties both before every test.
//
// Node-land, not Worker-land: excluded from tsconfig.json's `include`.
import path from "node:path";

import { cloudflarePool, cloudflareTest, readD1Migrations } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

const migrations = await readD1Migrations(path.join(import.meta.dirname, "migrations"));

// Two test-only bindings: the deploy form's secret (a fixed 43-character
// value here) and the migrations to apply. test/router.test.ts asserts the
// Worker sees nothing else, so a developer's stray `.dev.vars` shows up as a
// failure.
const TEST_SETUP_CODE = "test-setup-code-0123456789abcdefghijklmnopq";

const options = {
  wrangler: { configPath: "./wrangler.toml" },
  miniflare: { bindings: { SETUP_CODE: TEST_SETUP_CODE, TEST_MIGRATIONS: migrations } },
};

export default defineConfig({
  plugins: [cloudflareTest(options)],
  test: {
    include: ["test/**/*.test.ts"],
    setupFiles: ["./test/setup.ts"],
    pool: cloudflarePool(options),
  },
});
