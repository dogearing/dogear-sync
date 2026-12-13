import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";

import { LABEL_B, UNKNOWN_TOKEN, call, claim, errorOf, pairing, postJson, twoDevices } from "./harness";

const pair = (code: string, label = LABEL_B) => postJson("/v1/pair", { code, device_label: label });

describe("POST /v1/pairings", () => {
  it("gives a live device a code valid for 600 seconds, storing only its hash", async () => {
    const a = await claim();
    const response = await call("POST", "/v1/pairings", { token: a.token });
    expect(response.status).toBe(200);
    const body = (await response.json()) as { code: string; expires_s: number };
    expect(body.expires_s).toBe(600);
    expect(body.code).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
    const row = await env.DB.prepare("SELECT * FROM pairings").first<{ code_hash: string; expires_ms: number; created_ms: number }>();
    expect(JSON.stringify(row)).not.toContain(body.code.replace(/-/g, ""));
    expect(row!.expires_ms - row!.created_ms).toBe(600_000);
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

  it("voids every outstanding code after five wrong tries", async () => {
    const a = await claim();
    const code = await pairing(a.token);
    for (let i = 0; i < 5; i++) expect((await pair("WRNG-WRNG-WRNG")).status).toBe(403);
    // The right code, now, is refused like a wrong one.
    expect((await pair(code)).status).toBe(403);
    // A fresh code works again.
    expect((await pair(await pairing(a.token))).status).toBe(200);
  });

  it("still takes the right code after four wrong tries", async () => {
    const a = await claim();
    const code = await pairing(a.token);
    for (let i = 0; i < 4; i++) await pair("0000-0000-0000");
    expect((await pair(code)).status).toBe(200);
  });

  it("counts an empty or absurd code as a wrong try", async () => {
    const a = await claim();
    const code = await pairing(a.token);
    for (const wrong of ["", "x".repeat(100), 12345, null]) await postJson("/v1/pair", { code: wrong, device_label: LABEL_B });
    await pair("NOPE");
    expect((await pair(code)).status).toBe(403);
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
