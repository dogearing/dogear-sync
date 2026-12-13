import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";

import { BASE, call, claim } from "./harness";

describe("test harness", () => {
  it("gives the Worker BLOBS, DB and SETUP_CODE only (plus the test's migrations)", () => {
    const names = Object.keys(env).filter((k) => !k.startsWith("__VITEST_POOL_WORKERS_")).sort();
    expect(names).toEqual(["BLOBS", "DB", "SETUP_CODE", "TEST_MIGRATIONS"]);
  });
});

describe("GET /v1/info", () => {
  it("says protocol 1, unclaimed, then claimed", async () => {
    let response = await call("GET", "/v1/info");
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ protocol: 1, claimed: false });
    await claim();
    response = await call("GET", "/v1/info");
    expect(await response.json()).toEqual({ protocol: 1, claimed: true });
  });

  it("405s other methods with Allow", async () => {
    const response = await call("POST", "/v1/info");
    expect(response.status).toBe(405);
    expect(response.headers.get("Allow")).toBe("GET");
  });
});

describe("routing", () => {
  it("404s unknown paths and malformed segments", async () => {
    for (const [method, path] of [
      ["GET", "/"],
      ["GET", "/v2/info"],
      ["GET", "/v1/info/"],
      ["GET", "/v1/nope"],
      ["PUT", "/v1/log/0"],
      ["PUT", "/v1/log/-1"],
      ["PUT", "/v1/log/1234567890123"],
      ["PUT", "/v1/log/abc"],
      ["GET", "/v1/log/not-a-device/1"],
      ["GET", "/v1/log/%zz/1"],
      ["DELETE", "/v1/devices/ABCDEF"],
      ["GET", "/v1/audio/ABC"],
      ["GET", "/v1/snapshot/123"],
      ["PUT", "/v1/snapshot/abc"],
      ["PUT", "/v1/revoked/00000000000000000000000000000000/snapshot/0"],
    ] as const) {
      expect([method, path, (await call(method, path)).status]).toEqual([method, path, 404]);
    }
  });

  it("405s a known path with the wrong method", async () => {
    const device = "0".repeat(32);
    const sha = "a".repeat(64);
    for (const [method, path, allow] of [
      ["GET", "/v1/claim", "POST"],
      ["GET", "/v1/pair", "POST"],
      ["GET", "/v1/pairings", "POST"],
      ["POST", "/v1/devices", "GET"],
      ["GET", `/v1/devices/${device}`, "DELETE"],
      ["POST", "/v1/meta", "GET, PUT"],
      ["GET", "/v1/log/1", "PUT"],
      ["PUT", `/v1/log/${device}/1`, "GET"],
      ["GET", "/v1/log", "DELETE"],
      ["POST", "/v1/heads", "GET"],
      ["DELETE", "/v1/snapshot/1", "GET, PUT"],
      ["POST", `/v1/audio/${sha}`, "GET, HEAD, PUT, DELETE"],
      ["PUT", "/v1/audio", "GET"],
      ["GET", `/v1/revoked/${device}/log`, "DELETE"],
      ["GET", `/v1/revoked/${device}/snapshot/1`, "PUT"],
    ] as const) {
      const response = await call(method, path);
      expect([method, path, response.status, response.headers.get("Allow")]).toEqual([method, path, 405, allow]);
    }
  });

  it("sends no CORS headers and no-store on answers", async () => {
    const response = await call("GET", "/v1/info", { headers: { Origin: "https://evil.example" } });
    expect([...response.headers.keys()].filter((k) => k.startsWith("access-control-"))).toEqual([]);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(new URL(BASE).protocol).toBe("https:");
  });

  it("answers 500 with a fixed message when storage fails, echoing nothing", async () => {
    const broken = { prepare: () => { throw new Error("secret detail"); } } as unknown as D1Database;
    const response = await call("GET", "/v1/info", { env: { DB: broken } });
    expect(response.status).toBe(500);
    expect(await response.text()).not.toContain("secret detail");
  });
});
