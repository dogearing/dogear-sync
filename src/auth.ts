/** Bearer-token authentication. Only the SHA-256 of a token is ever stored. */

import { TOKEN_PATTERN, sha256Hex } from "./crypto";
import { type DeviceRow, deviceByTokenHash } from "./db";
import type { Env } from "./env";
import { errorResponse } from "./http";

const unauthorized = (): Response =>
  errorResponse(401, "unauthorized", "A valid device token is required.", undefined, { "WWW-Authenticate": 'Bearer realm="dogear-sync"' });

/** The calling device when its token is known and not revoked; a 401 otherwise. */
export async function authenticate(request: Request, env: Env): Promise<DeviceRow | Response> {
  const match = /^Bearer ([^\s]+)$/.exec(request.headers.get("Authorization") ?? "");
  if (!match || !TOKEN_PATTERN.test(match[1]!)) return unauthorized();
  const device = await deviceByTokenHash(env, await sha256Hex(match[1]!));
  if (!device || device.revoked_ms !== null) return unauthorized();
  return device;
}
