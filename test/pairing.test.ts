import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";

import { createPairing } from "../src/db";
import { LABEL_B, UNKNOWN_TOKEN, call, claim, errorOf, pairing, postJson, twoDevices } from "./harness";

const pair = (code: string, label = LABEL_B) => postJson("/v1/pair", { code, device_label: label });

/** The same id with a different (wrong) secret. */
function wrongSecret(code: string, n = 0): string {
  const [id, ...secret] = code.split("-");
  const flipped = secret.join("").replace(/./g, (ch, i) => (i === n % 12 ? (ch === "0" ? "1" : "0") : ch));
  return [id, flipped.slice(0, 4), flipped.slice(4, 8), flipped.slice(8)].join("-");
}

/** A different id with the same secret. */
function otherId(code: string, taken: string[]): string {
  const [, ...secret] = code.split("-");
  const id = ["ZZZZ", "YYYY", "XXXX"].find((c) => !taken.includes(c))!;
  return [id, ...secret].join("-");
}

const idOf = (code: string): string => code.split("-")[0]!;

describe("POST /v1/pairings", () => {
  it("gives a live device an id-plus-secret code valid for 600 seconds, storing only the secret's hash", async () => {
    const a = await claim();
    const response = await call("POST", "/v1/pairings", { token: a.token });
    expect(response.status).toBe(200);
    const body = (await response.json()) as { code: string; expires_s: number };
    expect(body.expires_s).toBe(600);
    expect(body.code).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}$/);
    const row = await env.DB.prepare("SELECT * FROM pairings").first<Record<string, unknown>>();
    const [id, ...secret] = body.code.split("-");
    expect(row!.pairing_id).toBe(id);
    for (const part of secret) expect(JSON.stringify(row)).not.toContain(part);
    expect(row!.secret_hash).toMatch(/^[0-9a-f]{64}$/);
    expect((row!.expires_ms as number) - (row!.created_ms as number)).toBe(600_000);
  });

  it("gives a fresh id when the one drawn is taken by a live code", async () => {
    const a = await claim();
    const ids = ["AAAA", "AAAA", "BBBB"];
    expect(await createPairing(env, "0".repeat(64), a.device_id, () => ids.shift()!)).toBe("AAAA");
    expect(await createPairing(env, "1".repeat(64), a.device_id, () => ids.shift()!)).toBe("BBBB");
  });

  it("401s without a token or with an unknown one", async () => {
    await claim();
    expect((await call("POST", "/v1/pairings")).status).toBe(401);
    expect((await call("POST", "/v1/pairings", { token: UNKNOWN_TOKEN })).status).toBe(401);
    expect((await call("POST", "/v1/pairings", { headers: { Authorization: "Basic abc" } })).status).toBe(401);
  });
});

describe("POST /v1/pair", () => {
  it("swaps a code for a new device and token", async () => {
    const [a, b] = await twoDevices();
    expect(b.device_id).not.toBe(a.device_id);
    expect(b.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const response = await call("GET", "/v1/devices", { token: b.token });
    expect(response.status).toBe(200);
  });

  it("forgives how a person types it: case, dashes, spaces, O for 0, I/L for 1", async () => {
    const a = await claim();
    const code = await pairing(a.token);
    const typed = ` ${code.toLowerCase().replace(/-/g, " ")} `.replace(/0/g, "o").replace(/1/g, "l");
    expect((await pair(typed)).status).toBe(200);
  });

  it("is single use", async () => {
    const a = await claim();
    const code = await pairing(a.token);
    expect((await pair(code)).status).toBe(200);
    const again = await pair(code);
    expect(again.status).toBe(403);
    expect(await errorOf(again)).toBe("bad_pairing_code");
  });

  it("lets only one of two simultaneous uses win", async () => {
    const a = await claim();
    const code = await pairing(a.token);
    const statuses = await Promise.all([pair(code), pair(code)].map((p) => p.then((r) => r.status)));
    expect(statuses.sort()).toEqual([200, 403]);
  });

  it("expires after ten minutes", async () => {
    const a = await claim();
    const code = await pairing(a.token);
    await env.DB.prepare("UPDATE pairings SET expires_ms = ?1").bind(Date.now() - 1).run();
    expect((await pair(code)).status).toBe(403);
  });

  it("voids a code after five wrong secrets, and only that code", async () => {
    const a = await claim();
    const target = await pairing(a.token);
    const other = await pairing(a.token);
    for (let i = 0; i < 5; i++) {
      const response = await pair(wrongSecret(target, i));
      expect(response.status).toBe(403);
      expect(await errorOf(response)).toBe("bad_pairing_code");
    }
    // The right secret, now, is refused like a wrong one...
    expect((await pair(target)).status).toBe(403);
    // ...and the other live code still works.
    expect((await pair(other)).status).toBe(200);
  });

  it("still takes the right code after four wrong secrets", async () => {
    const a = await claim();
    const code = await pairing(a.token);
    for (let i = 0; i < 4; i++) expect((await pair(wrongSecret(code, i))).status).toBe(403);
    expect((await pair(code)).status).toBe(200);
  });

  it("never locks anything for a wrong id: 403, counted against no code", async () => {
    const a = await claim();
    const code = await pairing(a.token);
    const taken = [idOf(code)];
    for (let i = 0; i < 20; i++) expect((await pair(otherId(code, taken))).status).toBe(403);
    expect((await env.DB.prepare("SELECT failures FROM pairings").first<{ failures: number }>())!.failures).toBe(0);
    expect((await pair(code)).status).toBe(200);
  });

  it("refuses malformed codes alike (403) without counting them", async () => {
    const a = await claim();
    const code = await pairing(a.token);
    for (const wrong of ["", "x".repeat(100), 12345, null, "NOPE", code.slice(0, -1), `${code}0`, `${idOf(code)}-UUUU-UUUU-UUUU`]) {
      const response = await postJson("/v1/pair", { code: wrong, device_label: LABEL_B });
      expect([wrong, response.status]).toEqual([wrong, 403]);
    }
    expect((await pair(code)).status).toBe(200);
  });

  it("does not count a bad label against the code (400, nothing consumed)", async () => {
    const a = await claim();
    const code = await pairing(a.token);
    for (let i = 0; i < 6; i++) expect((await pair(code, "not base64!")).status).toBe(400);
    expect((await pair(code)).status).toBe(200);
  });

  it("voids a code whose maker was revoked", async () => {
    const [a, b] = await twoDevices();
    const code = await pairing(b.token);
    expect((await call("DELETE", `/v1/devices/${b.device_id}`, { token: a.token })).status).toBe(200);
    expect((await pair(code)).status).toBe(403);
  });

  it("403s on an unclaimed server", async () => {
    expect((await pair("AAAA-BBBB-CCCC")).status).toBe(403);
  });
});
