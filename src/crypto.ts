/** Randomness, hashing and comparison. Web Crypto only. */

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

export function toHex(data: ArrayBuffer | Uint8Array): string {
  const view = data instanceof Uint8Array ? data : new Uint8Array(data);
  let s = "";
  for (const b of view) s += HEX[b];
  return s;
}

export function randomBytes(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function base64url(data: Uint8Array): string {
  let bin = "";
  for (const b of data) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function sha256(data: Uint8Array | string): Promise<Uint8Array> {
  const input = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", input));
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  return toHex(await sha256(data));
}

/**
 * Compares two strings in constant time. Both are hashed first, so the
 * comparison never depends on where they first differ, nor on their lengths.
 */
export async function timingSafeEqualStrings(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([sha256(a), sha256(b)]);
  return crypto.subtle.timingSafeEqual(ha, hb);
}

/** A device token: 256 random bits, base64url, 43 characters. */
export const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
export const newToken = (): string => base64url(randomBytes(32));

/** A device id: 128 random bits, 32 lowercase hex characters. */
export const DEVICE_ID_PATTERN = /^[0-9a-f]{32}$/;
export const newDeviceId = (): string => toHex(randomBytes(16));

/**
 * A pairing code: 12 Crockford base32 characters (60 bits), shown as
 * `XXXX-XXXX-XXXX` so a person can read it off one Mac and type it on the
 * other. Five wrong tries void every outstanding code (routes/pairing.ts), so
 * 60 bits is far more than guessing can reach.
 */
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export function newPairingCode(): string {
  const raw = randomBytes(12);
  let s = "";
  for (const b of raw) s += CROCKFORD[b & 31];
  return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}`;
}

/** Undoes what a person does to a code: case, dashes, spaces, O for 0, I/L for 1. */
export function normalizePairingCode(input: string): string {
  return input
    .toUpperCase()
    .replace(/[\s-]/g, "")
    .replace(/O/g, "0")
    .replace(/[IL]/g, "1");
}
