/**
 * Each device's append-only log of opaque batches, its snapshots, and the
 * cleanup a live Mac may do for a revoked one.
 */

import { authenticate } from "../auth";
import { sha256Hex } from "../crypto";
import { type DeviceRow, type HeadRow, advanceHead, allHeads, deviceById, headOf, raiseLogFloor, recordSnapshot } from "../db";
import type { Env } from "../env";
import { bytes, errorResponse, json, notFound, readCapped } from "../http";
import { deleteLogRange, logKey, snapKey, streamToR2 } from "../r2";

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

export async function handlePutLog(request: Request, env: Env, seq: number): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  const row = await mustHead(env, device.device_id);

  if (seq > row.head + 1) return conflict(`The next batch is ${row.head + 1}.`, row);
  if (seq <= row.log_floor) return gone();

  const body = await readCapped(request, LOG_CAP);
  if (body instanceof Response) return body;
  const digest = await sha256Hex(body);
  const key = logKey(device.device_id, seq);

  if (seq <= row.head) return samePut(env, key, digest, body.byteLength, row);

  // R2 first, then the head: until the head moves, nobody can read this key,
  // and a failed or lost attempt leaves the head where it was.
  await env.BLOBS.put(key, body, { sha256: digest, customMetadata: { sha256: digest } });
  if (!(await advanceHead(env, device.device_id, seq))) {
    const now = await mustHead(env, device.device_id);
    if (seq <= now.head) return samePut(env, key, digest, body.byteLength, now);
    return conflict(`The next batch is ${now.head + 1}.`, now);
  }
  return json({ head: seq });
}

/** A re-put of an accepted batch: fine when the bytes are the same, a conflict when not. */
async function samePut(env: Env, key: string, digest: string, size: number, row: HeadRow): Promise<Response> {
  const stored = await env.BLOBS.head(key);
  if (!stored) return gone();
  if (stored.customMetadata?.sha256 === digest && stored.size === size) return json({ head: row.head });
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
  const object = await env.BLOBS.get(logKey(deviceId, seq));
  if (!object) return gone();
  return bytes(object.body, object.size);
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
  const row = await mustHead(env, deviceId);
  if (seq > row.head) return conflict(`A snapshot cannot go past the head (${row.head}).`, row);
  const floor = Math.max(row.snapshot_through ?? 0, row.log_floor);
  if (seq < floor) {
    return conflict(`A snapshot through ${floor} or later is needed.`, row, { snapshot_through: row.snapshot_through });
  }

  const key = snapKey(deviceId, seq);
  const stored = await streamToR2(env, key, request, SNAPSHOT_CAP);
  if (stored instanceof Response) return stored;
  if (!(await recordSnapshot(env, deviceId, seq, stored.size))) {
    const now = await mustHead(env, deviceId);
    if (now.snapshot_through !== seq) await env.BLOBS.delete(key);
    return conflict("A newer snapshot arrived meanwhile.", now, { snapshot_through: now.snapshot_through });
  }
  if (row.snapshot_through !== null && row.snapshot_through !== seq) await env.BLOBS.delete(snapKey(deviceId, row.snapshot_through));
  return json({ through: seq });
}

export async function handleGetSnapshot(request: Request, env: Env, deviceId: string): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  const row = await headOf(env, deviceId);
  if (!row) return notFound("No such device.");
  if (row.snapshot_through === null) return notFound("This device has no snapshot.");
  const object = await env.BLOBS.get(snapKey(deviceId, row.snapshot_through));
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

async function deleteThrough(env: Env, row: HeadRow, through: number): Promise<Response> {
  if (through > row.log_floor) {
    // The floor first: from here on those batches read as 410, even if the
    // R2 deletes below are cut short (a retry finishes them).
    await raiseLogFloor(env, row.device_id, through);
    await deleteLogRange(env, row.device_id, row.log_floor + 1, through);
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
