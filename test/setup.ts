import { applyD1Migrations, env } from "cloudflare:test";
import { beforeEach } from "vitest";

// Every test starts from an empty database and an empty bucket. Not left to
// the pool's storage isolation, which has not always reset between `it()`s.
beforeEach(async () => {
  await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
  await env.DB.batch(["batches", "pairings", "audio", "meta", "heads", "devices"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  let cursor: string | undefined;
  do {
    const page = await env.BLOBS.list(cursor ? { cursor } : {});
    if (page.objects.length) await env.BLOBS.delete(page.objects.map((o) => o.key));
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
});
