/** Writing and deleting opaque bytes in the `BLOBS` bucket. */

import { toHex } from "./crypto";
import type { Env } from "./env";
import { badRequest, contentLength, errorResponse, tooLarge } from "./http";

export const SEQ_DIGITS = 12;
export const logKey = (device: string, seq: number): string => `log/${device}/${String(seq).padStart(SEQ_DIGITS, "0")}`;
export const snapKey = (device: string, seq: number): string => `snap/${device}/${seq}`;
export const audioKey = (sha: string): string => `audio/${sha}`;

/**
 * Streams a request body into R2 without holding it in memory: the body is
 * pumped, chunk by chunk, through a counter (and, for recordings, a SHA-256)
 * into a FixedLengthStream whose length is the request's `Content-Length`,
 * which R2 needs up front.
 *
 * With `expectSha256`, R2 is also given the checksum, so in production a
 * mismatching upload is refused by R2 itself and never becomes visible; the
 * Worker's own digest is the check that holds everywhere (Miniflare too), and
 * an object that slipped through is deleted again before answering.
 */
export async function streamToR2(
  env: Env,
  key: string,
  request: Request,
  cap: number,
  expectSha256?: string,
): Promise<{ size: number } | Response> {
  const length = contentLength(request);
  if (length === null) return errorResponse(411, "length_required", "Send Content-Length with the body.");
  if (Number.isNaN(length)) return badRequest("bad_length", "Content-Length is not a number.");
  if (length > cap) return tooLarge(cap);

  const fixed = new FixedLengthStream(length);
  const digest = expectSha256 ? new crypto.DigestStream("SHA-256") : null;
  const digestWriter = digest?.getWriter();
  const options: R2PutOptions = { httpMetadata: { contentType: "application/octet-stream" } };
  if (expectSha256) options.sha256 = expectSha256;
  const put = env.BLOBS.put(key, fixed.readable, options);

  // One explicit pump, so every promise along the way is awaited here: the
  // body is counted (and hashed) as it goes, and never more than `length`
  // bytes reach R2.
  let seen = 0;
  const pump = async (): Promise<void> => {
    const writer = fixed.writable.getWriter();
    const reader = request.body?.getReader();
    try {
      for (;;) {
        const next = reader ? await reader.read() : { done: true as const, value: undefined };
        if (next.done) break;
        seen += next.value.byteLength;
        if (seen > length) throw new Error("body longer than Content-Length");
        if (digestWriter) await digestWriter.write(next.value);
        await writer.write(next.value);
      }
      if (seen !== length) throw new Error("body shorter than Content-Length");
      await writer.close();
    } catch (e) {
      await reader?.cancel().catch(() => {});
      await writer.abort(e).catch(() => {});
      throw e;
    }
  };
  const [pumped, stored] = await Promise.allSettled([pump(), put]);

  if (seen !== length) {
    if (stored.status === "fulfilled") await env.BLOBS.delete(key);
    return badRequest("bad_length", "The body is not as long as Content-Length says.");
  }
  if (digestWriter && digest) {
    await digestWriter.close();
    const actual = toHex(await digest.digest);
    if (actual !== expectSha256) {
      if (stored.status === "fulfilled") await env.BLOBS.delete(key);
      return badRequest("sha256_mismatch", "The body's SHA-256 is not the one in the path.");
    }
  }
  if (pumped.status === "rejected") throw pumped.reason;
  if (stored.status === "rejected") throw stored.reason;
  return { size: length };
}

/** Deletes keys in batches of 1000 (R2's limit for one call). */
export async function deleteKeys(env: Env, keys: string[]): Promise<void> {
  for (let i = 0; i < keys.length; i += 1000) await env.BLOBS.delete(keys.slice(i, i + 1000));
}

/** Deletes log batches `from..=through` of one device. */
export async function deleteLogRange(env: Env, device: string, from: number, through: number): Promise<void> {
  const keys: string[] = [];
  for (let seq = from; seq <= through; seq++) {
    keys.push(logKey(device, seq));
    if (keys.length === 1000) await deleteKeys(env, keys.splice(0));
  }
  await deleteKeys(env, keys);
}
