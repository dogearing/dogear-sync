/** Writing and deleting opaque bytes in the `BLOBS` bucket. */

import { randomBytes, toHex } from "./crypto";
import type { Env } from "./env";
import { badRequest, contentLength, errorResponse, tooLarge } from "./http";

export const SEQ_DIGITS = 12;
const pad = (seq: number): string => String(seq).padStart(SEQ_DIGITS, "0");

/** One key per (seq, digest): different bytes for a seq never share a key, so an accepted batch is never overwritten. */
export const logKey = (device: string, seq: number, sha: string): string => `log/${device}/${pad(seq)}/${sha}`;
export const logPrefix = (device: string): string => `log/${device}/`;
/** A fresh key per snapshot upload, recorded in D1 (heads.snapshot_key). */
export const newSnapKey = (device: string, seq: number): string => `snap/${device}/${seq}/${toHex(randomBytes(16))}`;
export const audioKey = (sha: string): string => `audio/${sha}`;

export const SHA256_PATTERN = /^[0-9a-f]{64}$/;
export const SHA_HEADER = "X-DogEar-SHA256";

/**
 * The `X-DogEar-SHA256` header, lowercased: null when absent, a 400 when it
 * is not a SHA-256 in hex.
 */
export function shaHeader(request: Request): string | null | Response {
  const raw = request.headers.get(SHA_HEADER);
  if (raw === null) return null;
  const sha = raw.trim().toLowerCase();
  return SHA256_PATTERN.test(sha) ? sha : badRequest("bad_sha256", `${SHA_HEADER} must be a SHA-256 in hex.`);
}

/** R2's own "the SHA-256 you gave does not match the bytes" (error 10037; Miniflare raises the same). */
export function isChecksumMismatch(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /\(10037\)|SHA-256 checksum/i.test(message);
}

export const shaMismatch = (): Response => badRequest("sha256_mismatch", "The body's SHA-256 is not the one given.");

/**
 * Puts bytes already in memory (a log batch, meta). With `sha256`, R2 checks
 * the bytes against it and refuses a mismatch (a 400 here); the Worker never
 * hashes them itself, which on the Free plan's 10 ms of CPU it could not
 * afford for 8 MB.
 */
export async function putBytes(env: Env, key: string, body: Uint8Array, sha256?: string): Promise<true | Response> {
  const options: R2PutOptions = { httpMetadata: { contentType: "application/octet-stream" } };
  if (sha256) options.sha256 = sha256;
  try {
    await env.BLOBS.put(key, body, options);
    return true;
  } catch (error) {
    if (sha256 && isChecksumMismatch(error)) return shaMismatch();
    throw error;
  }
}

/**
 * Streams a request body into R2 without holding it in memory, and without
 * touching its bytes in JavaScript: the body is piped (natively) into a
 * FixedLengthStream of the request's `Content-Length`, which R2 needs up
 * front and which refuses a body of any other length. With `sha256`, R2
 * itself verifies the bytes and refuses a mismatch, so nothing is hashed in
 * the Worker (Miniflare verifies it the same way, so the tests cover it).
 */
export async function streamToR2(env: Env, key: string, request: Request, cap: number, sha256?: string): Promise<{ size: number } | Response> {
  const length = contentLength(request);
  if (length === null) return errorResponse(411, "length_required", "Send Content-Length with the body.");
  if (Number.isNaN(length)) return badRequest("bad_length", "Content-Length is not a number.");
  if (length > cap) return tooLarge(cap);

  const fixed = new FixedLengthStream(length);
  const source = request.body ?? new Response(new Uint8Array(0)).body!;
  const options: R2PutOptions = { httpMetadata: { contentType: "application/octet-stream" } };
  if (sha256) options.sha256 = sha256;
  const [piped, stored] = await Promise.allSettled([source.pipeTo(fixed.writable), env.BLOBS.put(key, fixed.readable, options)]);

  if (piped.status === "rejected") {
    if (stored.status === "fulfilled") await env.BLOBS.delete(key);
    return badRequest("bad_length", "The body is not as long as Content-Length says.");
  }
  if (stored.status === "rejected") {
    if (sha256 && isChecksumMismatch(stored.reason)) return shaMismatch();
    throw stored.reason;
  }
  return { size: length };
}

/** Deletes keys in batches of 1000 (R2's limit for one call). */
export async function deleteKeys(env: Env, keys: string[]): Promise<void> {
  for (let i = 0; i < keys.length; i += 1000) await env.BLOBS.delete(keys.slice(i, i + 1000));
}

/**
 * Deletes every R2 object of a device's log with seq <= `through`: accepted
 * batches and any a lost or crashed upload left behind. It lists from the
 * lowest key up (keys sort by seq: twelve digits), so it never walks past
 * `through`, and running it again after a cut-short run finishes the job.
 */
export async function deleteLogThrough(env: Env, device: string, through: number): Promise<void> {
  const prefix = logPrefix(device);
  let cursor: string | undefined;
  for (;;) {
    const page = await env.BLOBS.list({ prefix, ...(cursor ? { cursor } : {}) });
    const doomed: string[] = [];
    let past = false;
    for (const o of page.objects) {
      const seq = Number(o.key.slice(prefix.length, prefix.length + SEQ_DIGITS));
      if (seq > through) {
        past = true;
        break;
      }
      doomed.push(o.key);
    }
    await deleteKeys(env, doomed);
    if (past || !page.truncated) return;
    cursor = page.cursor;
  }
}
