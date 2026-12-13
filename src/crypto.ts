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
 * A pairing code: 16 Crockford base32 characters, shown as
 * `ABCD-EFGH-JKLM-NPQR` so a person can read it off one Mac and type it on the
 * other. The first group is a public id (20 bits) that finds the code; the
 * other three are its secret (60 bits), stored only as a hash and compared in
 * constant time. Five wrong secrets void that code alone (db.ts).
 */
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const PAIRING_ID_LENGTH = 4;
export const PAIRING_SECRET_LENGTH = 12;

function crockford(n: number): string {
  let s = "";
  for (const b of randomBytes(n)) s += CROCKFORD[b & 31]; // 256 is a multiple of 32: uniform
  return s;
}

export const newPairingId = (): string => crockford(PAIRING_ID_LENGTH);
export const newPairingSecret = (): string => crockford(PAIRING_SECRET_LENGTH);

export function formatPairingCode(id: string, secret: string): string {
  return [id, secret.slice(0, 4), secret.slice(4, 8), secret.slice(8, 12)].join("-");
}

/** Undoes what a person does to a code: case, dashes, spaces, O for 0, I/L for 1. */
export function normalizePairingCode(input: string): string {
  return input
    .toUpperCase()
    .replace(/[\s-]/g, "")
    .replace(/O/g, "0")
    .replace(/[IL]/g, "1");
}

/** `{ id, secret }` of a typed code, or null when it cannot be one. */
export function splitPairingCode(input: string): { id: string; secret: string } | null {
  const code = normalizePairingCode(input);
  if (code.length !== PAIRING_ID_LENGTH + PAIRING_SECRET_LENGTH || !/^[0-9A-HJKMNP-TV-Z]+$/.test(code)) return null;
  return { id: code.slice(0, PAIRING_ID_LENGTH), secret: code.slice(PAIRING_ID_LENGTH) };
}

export function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}
