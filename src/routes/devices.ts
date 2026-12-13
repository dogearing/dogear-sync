/** info, claim, pairings, pair, devices: who may talk to this server. */

import { authenticate } from "../auth";
import { newPairingCode, normalizePairingCode, sha256Hex, timingSafeEqualStrings } from "../crypto";
import {
  PAIRING_TTL_MS,
  consumePairing,
  countPairingFailure,
  createDevice,
  createPairing,
  deviceById,
  isClaimed,
  listDevices,
  revokeDevice,
} from "../db";
import type { Env } from "../env";
import { badRequest, errorResponse, json, notFound, readJsonObject } from "../http";

export const PROTOCOL = 1;

/** The shortest setup code the Worker accepts: 256 bits of base64url. */
export const MIN_SETUP_CODE = 43;

/**
 * A device label is the Mac's name, encrypted by the Mac, then base64. Either
 * alphabet, padded or not. The server stores it exactly as given.
 */
const LABEL_PATTERN = /^[A-Za-z0-9+/_-]+={0,2}$/;
export const MAX_LABEL = 4096;

function readLabel(body: Record<string, unknown>): string | Response {
  const label = body.device_label;
  if (typeof label !== "string" || label.length === 0 || label.length > MAX_LABEL || !LABEL_PATTERN.test(label)) {
    return badRequest("bad_device_label", `device_label must be base64, 1 to ${MAX_LABEL} characters.`);
  }
  return label;
}

export async function handleInfo(env: Env): Promise<Response> {
  return json({ protocol: PROTOCOL, claimed: await isClaimed(env) });
}

export async function handleClaim(request: Request, env: Env): Promise<Response> {
  const setupCode = env.SETUP_CODE?.trim() ?? "";
  if (setupCode.length < MIN_SETUP_CODE) {
    return errorResponse(
      503,
      "setup_code_missing",
      `This server has no SETUP_CODE secret of at least ${MIN_SETUP_CODE} characters, so it cannot be claimed. Set it to the code DogEar shows.`,
    );
  }
  const body = await readJsonObject(request);
  if (body instanceof Response) return body;
  if (await isClaimed(env)) return errorResponse(409, "already_claimed", "This server has already been claimed.");
  const offered = typeof body.setup_code === "string" ? body.setup_code.trim() : "";
  if (!(await timingSafeEqualStrings(offered, setupCode))) {
    return errorResponse(403, "bad_setup_code", "That is not this server's setup code.");
  }
  const label = readLabel(body);
  if (label instanceof Response) return label;
  const created = await createDevice(env, label, true);
  if (!created) return errorResponse(409, "already_claimed", "This server has already been claimed.");
  return json(created);
}

export async function handleCreatePairing(request: Request, env: Env): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  const code = newPairingCode();
  await createPairing(env, await sha256Hex(normalizePairingCode(code)), device.device_id);
  return json({ code, expires_s: PAIRING_TTL_MS / 1000 });
}

export async function handlePair(request: Request, env: Env): Promise<Response> {
  const body = await readJsonObject(request);
  if (body instanceof Response) return body;
  const label = readLabel(body);
  if (label instanceof Response) return label;
  const code = typeof body.code === "string" ? normalizePairingCode(body.code) : "";
  // Wrong, used, expired and voided codes all get the same answer.
  if (code.length === 0 || code.length > 64 || !(await consumePairing(env, await sha256Hex(code)))) {
    await countPairingFailure(env);
    return errorResponse(403, "bad_pairing_code", "That pairing code is wrong, used or expired. Make a new one on a paired Mac.");
  }
  const created = await createDevice(env, label, false);
  if (!created) throw new Error("device insert failed");
  return json(created);
}

export async function handleListDevices(request: Request, env: Env): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  return json(await listDevices(env));
}

export async function handleRevokeDevice(request: Request, env: Env, targetId: string): Promise<Response> {
  const device = await authenticate(request, env);
  if (device instanceof Response) return device;
  if (!(await deviceById(env, targetId))) return notFound("No such device.");
  await revokeDevice(env, targetId);
  return json({ device_id: targetId, revoked: true });
}
