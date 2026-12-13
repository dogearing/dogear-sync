/**
 * Each device's append-only log of opaque batches, its snapshots, and the
 * cleanup a live Mac may do for a revoked one.
 */

import { authenticate } from "../auth";
import { type DeviceRow, type HeadRow, allHeads, batchRow, commitBatch, deviceById, finishLogDelete, headOf, recordSnapshot } from "../db";
import type { Env } from "../env";
import { badRequest, bytes, errorResponse, json, notFound, readCapped } from "../http";
import { SHA_HEADER, deleteLogThrough, logKey, newSnapKey, putBytes, shaHeader, streamToR2 } from "../r2";

export const LOG_CAP = 8 * 1024 * 1024;
/** Under Cloudflare's 100 MB request-body limit on the Free and Pro plans. */
export const SNAPSHOT_CAP = 95 * 1024 * 1024;

const conflict = (message: string, row: HeadRow, extra?: Record<string, unknown>): Response =>
  errorResponse(409, "conflict", message, { head: row.head, ...extra });

const gone = (): Response => errorResponse(410, "gone", "That batch was deleted after a snapshot covered it.");

async function mustHead(env: Env, deviceId: string): Promise<HeadRow> {
  const row = await headOf(env, deviceId);
  if (!row) throw new Error("device without a head row");
  return row;
}

// ---------------------------------------------------------------------------
// PUT /v1/log/{seq}
// ---------------------------------------------------------------------------

/**
 * The batch's SHA-256 comes from the client (`X-DogEar-SHA256`, required)
 * and R2 checks the bytes against it: the Worker never hashes 8 MB itself.
 * An accepted batch's digest is in D1, and its bytes are under a key that
 * names the digest, so nothing can ever replace them.
 */
export async function handlePutLog(request: Request, env: Env, seq: number): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  const sha = shaHeader(request);
  if (sha instanceof Response) return sha;
  if (sha === null) return badRequest("sha256_required", `Send ${SHA_HEADER}: the SHA-256 of the body, in hex.`);

  const row = await mustHead(env, device.device_id);
  if (seq > row.head + 1) return conflict(`The next batch is ${row.head + 1}.`, row);
  if (seq <= row.head) return samePut(env, device.device_id, seq, sha, row);

  const body = await readCapped(request, LOG_CAP);
  if (body instanceof Response) return body;
  const key = logKey(device.device_id, seq, sha);
  const stored = await putBytes(env, key, body, sha);
  if (stored instanceof Response) return stored;

  if (await commitBatch(env, device.device_id, seq, sha, body.byteLength)) return json({ head: seq });

  // Lost a race for this seq. Same bytes: the winner's key is this key, keep it.
  const now = await mustHead(env, device.device_id);
  const winner = await batchRow(env, device.device_id, seq);
  if (winner?.sha256 === sha) return json({ head: now.head });
  await env.BLOBS.delete(key);
  if (seq <= now.head) return conflict("That batch was already accepted with different bytes.", now);
  return conflict(`The next batch is ${now.head + 1}.`, now);
}

/** A re-put of an accepted batch, judged by the digest D1 recorded: the same is a 200, another a 409. */
async function samePut(env: Env, deviceId: string, seq: number, sha: string, row: HeadRow): Promise<Response> {
  if (seq <= row.log_floor) return gone();
  const accepted = await batchRow(env, deviceId, seq);
  if (!accepted) return gone();
  if (accepted.sha256 === sha) return json({ head: row.head });
  return conflict("That batch was already accepted with different bytes.", row);
}

// ---------------------------------------------------------------------------
// GET /v1/heads, GET /v1/log/{device}/{seq}
// ---------------------------------------------------------------------------

export async function handleHeads(request: Request, env: Env): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  return json(await allHeads(env));
}

export async function handleGetLog(request: Request, env: Env, deviceId: string, seq: number): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  const row = await headOf(env, deviceId);
  if (!row) return notFound("No such device.");
  if (seq > row.head) return notFound("No such batch yet.");
  if (seq <= row.log_floor) return gone();
  const accepted = await batchRow(env, deviceId, seq);
  const object = accepted ? await env.BLOBS.get(logKey(deviceId, seq, accepted.sha256)) : null;
  // No object: being deleted right now (R2 goes before the floor).
  if (!accepted || !object) return gone();
  return bytes(object.body, object.size, { [SHA_HEADER]: accepted.sha256 });
}

// ---------------------------------------------------------------------------
// Snapshots
// ---------------------------------------------------------------------------

export async function handlePutSnapshot(request: Request, env: Env, seq: number): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  return putSnapshot(request, env, device.device_id, seq);
}

async function putSnapshot(request: Request, env: Env, deviceId: string, seq: number): Promise<Response> {
  // Optional here: when sent, R2 checks the snapshot against it.
  const sha = shaHeader(request);
  if (sha instanceof Response) return sha;
  const row = await mustHead(env, deviceId);
  if (seq > row.head) return conflict(`A snapshot cannot go past the head (${row.head}).`, row);
  const floor = Math.max(row.snapshot_through ?? 0, row.log_floor);
  if (seq < floor) {
    return conflict(`A snapshot through ${floor} or later is needed.`, row, { snapshot_through: row.snapshot_through });
  }

  // A fresh key per upload: concurrent uploads never share one, and the
  // winner is whoever's UPDATE lands.
  const key = newSnapKey(deviceId, seq);
  const stored = await streamToR2(env, key, request, SNAPSHOT_CAP, sha ?? undefined);
  if (stored instanceof Response) return stored;
  const recorded = await recordSnapshot(env, deviceId, seq, stored.size, key);
  if (!recorded) {
    await env.BLOBS.delete(key);
    const now = await mustHead(env, deviceId);
    return conflict("A newer snapshot arrived meanwhile.", now, { snapshot_through: now.snapshot_through });
  }
  // The one before last; the last stays one more round for in-flight GETs.
  if (recorded.displaced) await env.BLOBS.delete(recorded.displaced);
  return json({ through: seq });
}

export async function handleGetSnapshot(request: Request, env: Env, deviceId: string): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  const row = await headOf(env, deviceId);
  if (!row) return notFound("No such device.");
  if (row.snapshot_through === null || row.snapshot_key === null) return notFound("This device has no snapshot.");
  const object = await env.BLOBS.get(row.snapshot_key);
  if (!object) return notFound("This device has no snapshot.");
  return bytes(object.body, object.size, { "X-DogEar-Through": String(row.snapshot_through) });
}

// ---------------------------------------------------------------------------
// DELETE /v1/log?through=
// ---------------------------------------------------------------------------

export async function handleDeleteOwnLog(request: Request, env: Env, through: number): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  const row = await mustHead(env, device.device_id);
  if (row.snapshot_through === null || through > row.snapshot_through) {
    return conflict("Upload a snapshot covering those batches first.", row, { snapshot_through: row.snapshot_through });
  }
  return deleteThrough(env, row, through);
}

/**
 * R2 first, D1 after: the floor rises only once the bytes are gone, so a run
 * cut short leaves the floor where it was and a retry deletes the rest.
 */
async function deleteThrough(env: Env, row: HeadRow, through: number): Promise<Response> {
  if (through > row.log_floor) {
    await deleteLogThrough(env, row.device_id, through);
    await finishLogDelete(env, row.device_id, through);
  }
  return json({ through: Math.max(through, row.log_floor) });
}

// ---------------------------------------------------------------------------
// /v1/revoked/{device}/…: a live Mac cleans up after a revoked one
// ---------------------------------------------------------------------------

async function revokedTarget(request: Request, env: Env, targetId: string): Promise<DeviceRow | Response> {
  const caller = await authenticate(request, env);
  if (caller instanceof Response) return caller;
  const target = await deviceById(env, targetId);
  if (!target) return notFound("No such device.");
  if (target.revoked_ms === null) {
    return errorResponse(403, "not_revoked", "Only a revoked device's batches can be cleaned up by another device.");
  }
  return target;
}

export async function handleRevokedSnapshot(request: Request, env: Env, targetId: string, seq: number): Promise<Response> {
  const target = await revokedTarget(request, env, targetId);
  if (target instanceof Response) return target;
  return putSnapshot(request, env, target.device_id, seq);
}

export async function handleRevokedDeleteLog(request: Request, env: Env, targetId: string, through: number): Promise<Response> {
  const target = await revokedTarget(request, env, targetId);
  if (target instanceof Response) return target;
  const row = await mustHead(env, target.device_id);
  if (through > row.head) return conflict(`That device's log ends at ${row.head}.`, row);
  return deleteThrough(env, row, through);
}
