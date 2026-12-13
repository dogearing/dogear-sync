import { describe, expect, it } from "vitest";

import { LABEL_A, LABEL_B, UNKNOWN_TOKEN, bytesOf, call, claim, putLog, twoDevices } from "./harness";

describe("GET /v1/devices", () => {
  it("lists every device with its label as stored, creation time, revoked flag and head", async () => {
    const [a, b] = await twoDevices();
    await putLog(a.token, 1, bytesOf("one"));
    await putLog(a.token, 2, bytesOf("two"));
    const response = await call("GET", "/v1/devices", { token: b.token });
    expect(response.status).toBe(200);
    const list = (await response.json()) as Array<Record<string, unknown>>;
    expect(list.map((d) => Object.keys(d).sort())).toEqual([
      ["created_ms", "device_id", "device_label", "head", "revoked"],
      ["created_ms", "device_id", "device_label", "head", "revoked"],
    ]);
    const byId = Object.fromEntries(list.map((d) => [d.device_id, d]));
    expect(byId[a.device_id]).toMatchObject({ device_label: LABEL_A, revoked: false, head: 2 });
    expect(byId[b.device_id]).toMatchObject({ device_label: LABEL_B, revoked: false, head: 0 });
    expect(typeof byId[a.device_id]!.created_ms).toBe("number");
  });

  it("401s without a token", async () => {
    await claim();
    expect((await call("GET", "/v1/devices")).status).toBe(401);
    expect((await call("GET", "/v1/devices", { token: UNKNOWN_TOKEN })).status).toBe(401);
  });
});

describe("DELETE /v1/devices/{id}", () => {
  it("revokes: the token stops working (401) and the device stays listed as revoked", async () => {
    const [a, b] = await twoDevices();
    const response = await call("DELETE", `/v1/devices/${b.device_id}`, { token: a.token });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ device_id: b.device_id, revoked: true });
    for (const [m, p] of [
      ["GET", "/v1/devices"],
      ["GET", "/v1/heads"],
      ["POST", "/v1/pairings"],
      ["GET", "/v1/meta"],
      ["PUT", "/v1/log/1"],
    ] as const) {
      expect([m, p, (await call(m, p, { token: b.token })).status]).toEqual([m, p, 401]);
    }
    const list = (await (await call("GET", "/v1/devices", { token: a.token })).json()) as Array<{ device_id: string; revoked: boolean }>;
    expect(list.find((d) => d.device_id === b.device_id)!.revoked).toBe(true);
  });

  it("is idempotent, and a Mac may revoke itself", async () => {
    const [a, b] = await twoDevices();
    expect((await call("DELETE", `/v1/devices/${b.device_id}`, { token: a.token })).status).toBe(200);
    expect((await call("DELETE", `/v1/devices/${b.device_id}`, { token: a.token })).status).toBe(200);
    expect((await call("DELETE", `/v1/devices/${a.device_id}`, { token: a.token })).status).toBe(200);
    expect((await call("GET", "/v1/devices", { token: a.token })).status).toBe(401);
  });

  it("404s an unknown device and 401s a revoked caller", async () => {
    const [a, b] = await twoDevices();
    expect((await call("DELETE", `/v1/devices/${"f".repeat(32)}`, { token: a.token })).status).toBe(404);
    await call("DELETE", `/v1/devices/${b.device_id}`, { token: a.token });
    expect((await call("DELETE", `/v1/devices/${a.device_id}`, { token: b.token })).status).toBe(401);
  });
});
