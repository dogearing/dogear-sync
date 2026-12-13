/** The one shared, versioned meta document (`If-Match` optimistic concurrency). */

import { authenticate } from "../auth";
import { randomBytes, toHex } from "../crypto";
import { getMeta, swapMeta } from "../db";
import type { Env } from "../env";
import { bytes, errorResponse, json, readCapped } from "../http";

export const META_CAP = 1024 * 1024;
const VERSION = "X-DogEar-Version";

export async function handleGetMeta(request: Request, env: Env): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  const row = await getMeta(env);
  const object = row ? await env.BLOBS.get(row.r2_key) : null;
  if (!row || !object) return errorResponse(404, "not_found", "No meta has been written yet.", { version: 0 }, { [VERSION]: "0" });
  return bytes(object.body, object.size, { [VERSION]: String(row.version) });
}

function parseIfMatch(request: Request): number | null {
  const raw = request.headers.get("If-Match");
  if (raw === null) return null;
  const m = /^\s*(?:W\/)?"?(\d{1,15})"?\s*$/.exec(raw);
  return m ? Number(m[1]) : Number.NaN;
}

export async function handlePutMeta(request: Request, env: Env): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  const expected = parseIfMatch(request);
  if (expected === null) return errorResponse(428, "if_match_required", "Send If-Match: <version> (0 for the first write).");
  if (Number.isNaN(expected)) return errorResponse(400, "bad_if_match", "If-Match must be a version number.");

  const mismatch = (current: number): Response =>
    errorResponse(412, "version_mismatch", "Meta has changed since that version.", { version: current }, { [VERSION]: String(current) });
  const before = await getMeta(env);
  if ((before?.version ?? 0) !== expected) return mismatch(before?.version ?? 0);

  const body = await readCapped(request, META_CAP);
  if (body instanceof Response) return body;

  // A fresh key per write: a writer that loses the race below never
  // overwrites the winner's bytes. The key replaced stays until the next
  // replace, so a GET that read the old row still finds it.
  const key = `meta/${toHex(randomBytes(16))}`;
  await env.BLOBS.put(key, body, { httpMetadata: { contentType: "application/octet-stream" } });
  const swapped = await swapMeta(env, expected, key, body.byteLength);
  if (!swapped) {
    await env.BLOBS.delete(key);
    return mismatch((await getMeta(env))?.version ?? 0);
  }
  if (swapped.displaced) await env.BLOBS.delete(swapped.displaced);
  const version = expected + 1;
  return json({ version }, 200, { [VERSION]: String(version) });
}
