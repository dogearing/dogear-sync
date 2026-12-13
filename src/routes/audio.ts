/** Encrypted recordings, addressed by the SHA-256 of their ciphertext. */

import { authenticate } from "../auth";
import { audioRow, deleteAudioRow, listAudio, recordAudio } from "../db";
import type { Env } from "../env";
import { badRequest, bytes, errorResponse, json, notFound } from "../http";
import { audioKey, streamToR2 } from "../r2";

/** As large as a snapshot. Cloudflare's own request-size limit (100 MB on Free and Pro) is lower. */
export const AUDIO_CAP = 256 * 1024 * 1024;
export const SHA256_PATTERN = /^[0-9a-f]{64}$/;
export const LIST_DEFAULT = 100;
export const LIST_MAX = 1000;

export async function handlePutAudio(request: Request, env: Env, sha: string): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  // Content-addressed: if it is here, it is these bytes already.
  const existing = await audioRow(env, sha);
  if (existing && (await env.BLOBS.head(audioKey(sha)))) return json({ sha256: sha, size: existing.size });
  const stored = await streamToR2(env, audioKey(sha), request, AUDIO_CAP, sha);
  if (stored instanceof Response) return stored;
  await recordAudio(env, sha, stored.size);
  return json({ sha256: sha, size: stored.size });
}

export async function handleGetAudio(request: Request, env: Env, sha: string, headOnly: boolean): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  if (headOnly) {
    const object = await env.BLOBS.head(audioKey(sha));
    if (!object) return new Response(null, { status: 404, headers: { "Cache-Control": "no-store" } });
    return bytes(null, object.size);
  }
  const object = await env.BLOBS.get(audioKey(sha));
  if (!object) return notFound("No such recording.");
  return bytes(object.body, object.size);
}

export async function handleDeleteAudio(request: Request, env: Env, sha: string): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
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
