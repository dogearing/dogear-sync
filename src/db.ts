/** D1 bookkeeping. Every query is here; routes never write SQL. */

import { newDeviceId, newToken, sha256Hex } from "./crypto";
import type { Env } from "./env";

export interface DeviceRow {
  device_id: string;
  device_label: string;
  created_ms: number;
  revoked_ms: number | null;
}

export interface HeadRow {
  device_id: string;
  head: number;
  log_floor: number;
  snapshot_through: number | null;
  snapshot_size: number | null;
}

export interface MetaRow {
  version: number;
  r2_key: string;
  size: number;
}

export async function isClaimed(env: Env): Promise<boolean> {
  return (await env.DB.prepare("SELECT 1 AS x FROM devices LIMIT 1").first()) !== null;
}

export async function deviceByTokenHash(env: Env, tokenHash: string): Promise<DeviceRow | null> {
  return env.DB.prepare("SELECT device_id, device_label, created_ms, revoked_ms FROM devices WHERE token_hash = ?1")
    .bind(tokenHash)
    .first<DeviceRow>();
}

export async function deviceById(env: Env, deviceId: string): Promise<DeviceRow | null> {
  return env.DB.prepare("SELECT device_id, device_label, created_ms, revoked_ms FROM devices WHERE device_id = ?1")
    .bind(deviceId)
    .first<DeviceRow>();
}

/**
 * Adds a device and its head row in one transaction. With `onlyIfUnclaimed`
 * the insert happens only while no device exists at all, so two concurrent
 * claims cannot both win. Returns null when that guard refused.
 */
export async function createDevice(
  env: Env,
  label: string,
  onlyIfUnclaimed: boolean,
): Promise<{ device_id: string; token: string } | null> {
  const deviceId = newDeviceId();
  const token = newToken();
  const tokenHash = await sha256Hex(token);
  const now = Date.now();
  const insert = onlyIfUnclaimed
    ? "INSERT INTO devices (device_id, device_label, token_hash, created_ms) SELECT ?1, ?2, ?3, ?4 WHERE NOT EXISTS (SELECT 1 FROM devices)"
    : "INSERT INTO devices (device_id, device_label, token_hash, created_ms) VALUES (?1, ?2, ?3, ?4)";
  const [inserted] = await env.DB.batch([
    env.DB.prepare(insert).bind(deviceId, label, tokenHash, now),
    env.DB.prepare("INSERT INTO heads (device_id) SELECT ?1 WHERE EXISTS (SELECT 1 FROM devices WHERE device_id = ?1)").bind(deviceId),
  ]);
  if (!inserted || inserted.meta.changes !== 1) return null;
  return { device_id: deviceId, token };
}

export interface DeviceListing {
  device_id: string;
  device_label: string;
  created_ms: number;
  revoked: boolean;
  head: number;
}

export async function listDevices(env: Env): Promise<DeviceListing[]> {
  const { results } = await env.DB.prepare(
    "SELECT d.device_id, d.device_label, d.created_ms, d.revoked_ms, COALESCE(h.head, 0) AS head FROM devices d LEFT JOIN heads h ON h.device_id = d.device_id ORDER BY d.created_ms, d.device_id",
  ).all<DeviceRow & { head: number }>();
  return results.map((r) => ({
    device_id: r.device_id,
    device_label: r.device_label,
    created_ms: r.created_ms,
    revoked: r.revoked_ms !== null,
    head: r.head,
  }));
}

/** Revokes a device and voids the pairing codes it made. Idempotent. */
export async function revokeDevice(env: Env, deviceId: string): Promise<void> {
  await env.DB.batch([
    env.DB.prepare("UPDATE devices SET revoked_ms = ?2 WHERE device_id = ?1 AND revoked_ms IS NULL").bind(deviceId, Date.now()),
    env.DB.prepare("DELETE FROM pairings WHERE created_by = ?1 AND used_ms IS NULL").bind(deviceId),
  ]);
}

export async function allHeads(env: Env): Promise<Record<string, number>> {
  const { results } = await env.DB.prepare("SELECT device_id, head FROM heads ORDER BY device_id").all<{ device_id: string; head: number }>();
  const out: Record<string, number> = {};
  for (const r of results) out[r.device_id] = r.head;
  return out;
}

export async function headOf(env: Env, deviceId: string): Promise<HeadRow | null> {
  return env.DB.prepare("SELECT device_id, head, log_floor, snapshot_through, snapshot_size FROM heads WHERE device_id = ?1")
    .bind(deviceId)
    .first<HeadRow>();
}

/** Moves a head from seq-1 to seq. False when someone else moved it first. */
export async function advanceHead(env: Env, deviceId: string, seq: number): Promise<boolean> {
  const r = await env.DB.prepare("UPDATE heads SET head = ?2 WHERE device_id = ?1 AND head = ?2 - 1").bind(deviceId, seq).run();
  return r.meta.changes === 1;
}

/** Records a newer (or the same) snapshot. False when a newer one is already recorded. */
export async function recordSnapshot(env: Env, deviceId: string, through: number, size: number): Promise<boolean> {
  const r = await env.DB.prepare(
    "UPDATE heads SET snapshot_through = ?2, snapshot_size = ?3 WHERE device_id = ?1 AND (snapshot_through IS NULL OR snapshot_through <= ?2)",
  )
    .bind(deviceId, through, size)
    .run();
  return r.meta.changes === 1;
}

/** Raises the deletion floor; never lowers it. */
export async function raiseLogFloor(env: Env, deviceId: string, through: number): Promise<void> {
  await env.DB.prepare("UPDATE heads SET log_floor = ?2 WHERE device_id = ?1 AND log_floor < ?2").bind(deviceId, through).run();
}

// ---------------------------------------------------------------------------
// Pairing codes
// ---------------------------------------------------------------------------

export const PAIRING_TTL_MS = 10 * 60 * 1000;
export const PAIRING_MAX_FAILURES = 5;

/**
 * Stores a new code under a fresh id, retrying while the id is taken by a
 * live code (20 bits: rare, but possible). Returns the id it got.
 */
export async function createPairing(env: Env, secretHash: string, createdBy: string, newId: () => string): Promise<string> {
  const now = Date.now();
  // Dead codes are useless; clearing them frees their ids.
  await env.DB.prepare("DELETE FROM pairings WHERE used_ms IS NOT NULL OR expires_ms <= ?1 OR failures >= ?2").bind(now, PAIRING_MAX_FAILURES).run();
  for (let attempt = 0; attempt < 8; attempt++) {
    const id = newId();
    const r = await env.DB.prepare(
      "INSERT INTO pairings (pairing_id, secret_hash, created_by, created_ms, expires_ms) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (pairing_id) DO NOTHING",
    )
      .bind(id, secretHash, createdBy, now, now + PAIRING_TTL_MS)
      .run();
    if (r.meta.changes === 1) return id;
  }
  throw new Error("no free pairing id");
}

/** A live code by its public id: unused, unexpired, under five wrong tries, made by a live device. */
export async function livePairing(env: Env, id: string): Promise<{ secret_hash: string } | null> {
  return env.DB.prepare(
    "SELECT secret_hash FROM pairings WHERE pairing_id = ?1 AND used_ms IS NULL AND expires_ms > ?2 AND failures < ?3 AND created_by IN (SELECT device_id FROM devices WHERE revoked_ms IS NULL)",
  )
    .bind(id, Date.now(), PAIRING_MAX_FAILURES)
    .first<{ secret_hash: string }>();
}

/** Uses up a live code atomically. True when this call is the one that used it. */
export async function consumePairing(env: Env, id: string): Promise<boolean> {
  const now = Date.now();
  const row = await env.DB.prepare(
    "UPDATE pairings SET used_ms = ?2 WHERE pairing_id = ?1 AND used_ms IS NULL AND expires_ms > ?2 AND failures < ?3 RETURNING pairing_id",
  )
    .bind(id, now, PAIRING_MAX_FAILURES)
    .first();
  return row !== null;
}

/** A wrong secret counts against that code only; the fifth voids it. */
export async function countPairingFailure(env: Env, id: string): Promise<void> {
  await env.DB.prepare("UPDATE pairings SET failures = failures + 1 WHERE pairing_id = ?1 AND used_ms IS NULL").bind(id).run();
}

// ---------------------------------------------------------------------------
// Meta
// ---------------------------------------------------------------------------

export async function getMeta(env: Env): Promise<MetaRow | null> {
  return env.DB.prepare("SELECT version, r2_key, size FROM meta WHERE id = 1").first<MetaRow>();
}

/** Moves meta from `expected` to `expected + 1`. False on a lost race. */
export async function swapMeta(env: Env, expected: number, r2Key: string, size: number): Promise<boolean> {
  const now = Date.now();
  const stmt =
    expected === 0
      ? env.DB.prepare("INSERT INTO meta (id, version, r2_key, size, updated_ms) VALUES (1, 1, ?1, ?2, ?3) ON CONFLICT (id) DO NOTHING").bind(
          r2Key,
          size,
          now,
        )
      : env.DB.prepare("UPDATE meta SET version = version + 1, r2_key = ?1, size = ?2, updated_ms = ?3 WHERE id = 1 AND version = ?4").bind(
          r2Key,
          size,
          now,
          expected,
        );
  return (await stmt.run()).meta.changes === 1;
}

// ---------------------------------------------------------------------------
// Audio
// ---------------------------------------------------------------------------

export interface AudioRow {
  sha256: string;
  size: number;
  uploaded_ms: number;
}

export async function audioRow(env: Env, sha: string): Promise<AudioRow | null> {
  return env.DB.prepare("SELECT sha256, size, uploaded_ms FROM audio WHERE sha256 = ?1").bind(sha).first<AudioRow>();
}

export async function recordAudio(env: Env, sha: string, size: number): Promise<void> {
  await env.DB.prepare("INSERT INTO audio (sha256, size, uploaded_ms) VALUES (?1, ?2, ?3) ON CONFLICT (sha256) DO NOTHING")
    .bind(sha, size, Date.now())
    .run();
}

export async function deleteAudioRow(env: Env, sha: string): Promise<boolean> {
  return (await env.DB.prepare("DELETE FROM audio WHERE sha256 = ?1").bind(sha).run()).meta.changes === 1;
}

export async function listAudio(env: Env, after: string, limit: number): Promise<AudioRow[]> {
  const { results } = await env.DB.prepare("SELECT sha256, size, uploaded_ms FROM audio WHERE sha256 > ?1 ORDER BY sha256 LIMIT ?2")
    .bind(after, limit)
    .all<AudioRow>();
  return results;
}
