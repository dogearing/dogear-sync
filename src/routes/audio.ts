/**
 * Encrypted recordings, addressed by the SHA-256 of their ciphertext.
 *
 * D1's row is what says a recording is here: GET, HEAD and the list answer
 * from it, so an object R2 kept without a row (a put whose row was never
 * written) reads as absent, the Mac uploads it again, and that PUT writes
 * the row.
 */

import { authenticate } from "../auth";
import { toHex } from "../crypto";
import { audioRow, deleteAudioRow, listAudio, recordAudio } from "../db";
import type { Env } from "../env";
import { badRequest, bytes, errorResponse, json, notFound } from "../http";
import { SHA256_PATTERN, audioKey, streamToR2 } from "../r2";

export { SHA256_PATTERN };

/** As large as a snapshot: under Cloudflare's 100 MB request-body limit on Free and Pro. */
export const AUDIO_CAP = 95 * 1024 * 1024;
export const LIST_DEFAULT = 100;
export const LIST_MAX = 1000;

/** The recording's sha256 and its R2 object, when both D1 and R2 have it. */
async function present(env: Env, sha: string): Promise<R2Object | null> {
  if (!(await audioRow(env, sha))) return null;
  return env.BLOBS.head(audioKey(sha));
}

export async function handlePutAudio(request: Request, env: Env, sha: string): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  // Content-addressed: an object R2 already verified against this sha256 is
  // these bytes. Write (or repair) the row and skip the upload.
  const existing = await env.BLOBS.head(audioKey(sha));
  if (existing && existing.checksums.sha256 && toHex(existing.checksums.sha256) === sha) {
    await recordAudio(env, sha, existing.size);
    return json({ sha256: sha, size: existing.size });
  }
  // R2 verifies the body against the sha256 in the path; the Worker does not hash it.
  const stored = await streamToR2(env, audioKey(sha), request, AUDIO_CAP, sha);
  if (stored instanceof Response) return stored;
  await recordAudio(env, sha, stored.size);
  return json({ sha256: sha, size: stored.size });
}


export async function handleGetAudio(request: Request, env: Env, sha: string, headOnly: boolean): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  if (headOnly) {
    const object = await present(env, sha);
    if (!object) return new Response(null, { status: 404, headers: { "Cache-Control": "no-store" } });
    return bytes(null, object.size);
  }
  const object = (await audioRow(env, sha)) ? await env.BLOBS.get(audioKey(sha)) : null;
  if (!object) return notFound("No such recording.");
  return bytes(object.body, object.size);
}

export async function handleDeleteAudio(request: Request, env: Env, sha: string): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  // The row first: from then on it reads as absent, even if the R2 delete fails.
  const hadRow = await deleteAudioRow(env, sha);
  const object = await env.BLOBS.head(audioKey(sha));
  if (object) await env.BLOBS.delete(audioKey(sha));
  if (!hadRow && !object) return notFound("No such recording.");
  return json({ sha256: sha, deleted: true });
}

export async function handleListAudio(request: Request, env: Env, url: URL): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  const after = url.searchParams.get("after") ?? "";
  if (after !== "" && !SHA256_PATTERN.test(after)) return badRequest("bad_after", "after must be a lowercase hex SHA-256.");
  const rawLimit = url.searchParams.get("limit");
  let limit = LIST_DEFAULT;
  if (rawLimit !== null && rawLimit !== "") {
    if (!/^\d{1,4}$/.test(rawLimit) || Number(rawLimit) < 1 || Number(rawLimit) > LIST_MAX) {
      return errorResponse(400, "bad_limit", `limit must be 1 to ${LIST_MAX}.`);
    }
    limit = Number(rawLimit);
  }
  return json(await listAudio(env, after, limit));
}
