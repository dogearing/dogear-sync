import { env } from "cloudflare:test";
import { expect } from "vitest";

import worker from "../src/index";
import type { Env } from "../src/env";

export const BASE = "https://dogear-sync.example.workers.dev";
export const SETUP_CODE = "test-setup-code-0123456789abcdefghijklmnopq";

/** An encrypted label as the Mac would send it: base64 of opaque bytes. */
export const LABEL_A = "q83vASNFZ4mrze8BI0VniQ==";
export const LABEL_B = "AAECAwQFBgcICQoLDA0ODw";

export interface Device {
  device_id: string;
  token: string;
}

/** Dispatches straight at the Worker's `fetch`, with the test bindings (or overrides). */
export function call(
  method: string,
  path: string,
  init: { token?: string; body?: BodyInit | null; headers?: Record<string, string>; env?: Partial<Env> } = {},
): Promise<Response> {
  const headers = new Headers(init.headers);
  if (init.token) headers.set("Authorization", `Bearer ${init.token}`);
  const request = new Request(`${BASE}${path}`, { method, headers, body: init.body ?? null });
  return worker.fetch(request, { ...env, ...init.env } as Env);
}

/** A body with an explicit Content-Length, as a real HTTP client sends it. */
export function sized(data: Uint8Array, token?: string, extra: Record<string, string> = {}) {
  return { token, body: data, headers: { "Content-Length": String(data.byteLength), ...extra } };
}

export const postJson = (path: string, body: unknown, token?: string) =>
  call("POST", path, { token, body: JSON.stringify(body), headers: { "Content-Type": "application/json" } });

export async function claim(label = LABEL_A): Promise<Device> {
  const response = await postJson("/v1/claim", { setup_code: SETUP_CODE, device_label: label });
  expect(response.status).toBe(200);
  return response.json();
}

export async function pairing(token: string): Promise<string> {
  const response = await call("POST", "/v1/pairings", { token });
  expect(response.status).toBe(200);
  return ((await response.json()) as { code: string }).code;
}

/** Claims, then pairs a second Mac. */
export async function twoDevices(): Promise<[Device, Device]> {
  const a = await claim();
  const code = await pairing(a.token);
  const response = await postJson("/v1/pair", { code, device_label: LABEL_B });
  expect(response.status).toBe(200);
  return [a, await response.json()];
}

export const bytesOf = (text: string): Uint8Array => new TextEncoder().encode(text);

/** PUT /v1/log/{seq} as the client sends it: Content-Length and X-DogEar-SHA256 (of `data`, unless `sha` says otherwise). */
export async function putLog(token: string, seq: number, data: Uint8Array, sha?: string): Promise<Response> {
  return call("PUT", `/v1/log/${seq}`, sized(data, token, { "X-DogEar-SHA256": sha ?? (await sha256Hex(data)) }));
}

/** The R2 keys under a prefix, in order. */
export async function keys(prefix: string): Promise<string[]> {
  const { env } = await import("cloudflare:test");
  return (await env.BLOBS.list({ prefix })).objects.map((o) => o.key);
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function errorOf(response: Response): Promise<string> {
  return ((await response.json()) as { error: string }).error;
}

/** A random-looking but valid token nobody holds. */
export const UNKNOWN_TOKEN = "A".repeat(43);

/** The bytes of a response as UTF-8 (bodies here are octet-stream, so not `.text()`). */
export async function textOf(response: Response): Promise<string> {
  return new TextDecoder().decode(await response.arrayBuffer());
}
