/**
 * The Worker's bindings: one R2 bucket, one D1 database, one secret.
 *
 * `BLOBS` holds opaque bytes: `log/<device>/<seq, 12 digits>`,
 * `snap/<device>/<seq>`, `audio/<sha256>` and `meta/<random>`. `DB` holds the
 * bookkeeping (migrations/). `SETUP_CODE` is the deploy form's secret; it is
 * optional here because a deploy without it must still answer (and refuse to
 * be claimed). scripts/wrangler-config.test.mjs fails if wrangler.toml ever
 * declares another binding.
 */
export interface Env {
  BLOBS: R2Bucket;
  DB: D1Database;
  SETUP_CODE?: string;
}
