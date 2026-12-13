import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";

import { bytesOf, call, claim, errorOf, twoDevices, textOf } from "./harness";

const putMeta = (token: string, body: Uint8Array, ifMatch?: string) =>
  call("PUT", "/v1/meta", { token, body, headers: ifMatch === undefined ? {} : { "If-Match": ifMatch } });

describe("GET/PUT /v1/meta", () => {
  it("starts empty at version 0, then versions every write", async () => {
    const [a, b] = await twoDevices();
    const empty = await call("GET", "/v1/meta", { token: a.token });
    expect(empty.status).toBe(404);
    expect(empty.headers.get("X-DogEar-Version")).toBe("0");

    const first = await putMeta(a.token, bytesOf("wrapped key v1"), "0");
    expect(first.status).toBe(200);
    expect(first.headers.get("X-DogEar-Version")).toBe("1");
    expect(await first.json()).toEqual({ version: 1 });

    const got = await call("GET", "/v1/meta", { token: b.token });
    expect(got.status).toBe(200);
    expect(got.headers.get("X-DogEar-Version")).toBe("1");
    expect(got.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(await textOf(got)).toBe("wrapped key v1");

    const second = await putMeta(b.token, bytesOf("wrapped key v2"), '"1"');
    expect(second.status).toBe(200);
    expect(second.headers.get("X-DogEar-Version")).toBe("2");
    expect(await textOf(await call("GET", "/v1/meta", { token: a.token }))).toBe("wrapped key v2");
    // The current version's bytes and the previous one's (for a GET that read the old row).
    expect((await env.BLOBS.list({ prefix: "meta/" })).objects).toHaveLength(2);
    expect((await putMeta(a.token, bytesOf("wrapped key v3"), "2")).status).toBe(200);
    expect((await env.BLOBS.list({ prefix: "meta/" })).objects).toHaveLength(2);
    expect(await textOf(await call("GET", "/v1/meta", { token: b.token }))).toBe("wrapped key v3");
  });

  it("412s a stale If-Match, and If-Match: 0 once meta exists", async () => {
    const a = await claim();
    expect((await putMeta(a.token, bytesOf("v1"), "0")).status).toBe(200);
    for (const stale of ["0", "2", "7"]) {
      const response = await putMeta(a.token, bytesOf("lost"), stale);
      expect([stale, response.status]).toEqual([stale, 412]);
      expect(response.headers.get("X-DogEar-Version")).toBe("1");
      expect(await response.json()).toMatchObject({ error: "version_mismatch", version: 1 });
    }
    expect(await textOf(await call("GET", "/v1/meta", { token: a.token }))).toBe("v1");
  });

  it("keeps the replaced bytes readable until the next replace", async () => {
    const a = await claim();
    await putMeta(a.token, bytesOf("v1"), "0");
    const v1Key = (await env.DB.prepare("SELECT r2_key FROM meta").first<{ r2_key: string }>())!.r2_key;
    await putMeta(a.token, bytesOf("v2"), "1");
    // A GET that read the row at v1 fetches v1's key now: still there.
    expect(new TextDecoder().decode(await (await env.BLOBS.get(v1Key))!.arrayBuffer())).toBe("v1");
    await putMeta(a.token, bytesOf("v3"), "2");
    expect(await env.BLOBS.head(v1Key)).toBeNull();
  });

  it("412s If-Match other than 0 before anything was written", async () => {
    const a = await claim();
    expect((await putMeta(a.token, bytesOf("x"), "1")).status).toBe(412);
  });

  it("lets one of two writers from the same version win; the loser's bytes leave nothing behind", async () => {
    const [a, b] = await twoDevices();
    const statuses = await Promise.all([putMeta(a.token, bytesOf("A"), "0"), putMeta(b.token, bytesOf("B"), "0")].map((p) => p.then((r) => r.status)));
    expect(statuses.sort()).toEqual([200, 412]);
    expect((await env.BLOBS.list({ prefix: "meta/" })).objects).toHaveLength(1);
  });

  it("428s without If-Match, 400s a garbled one", async () => {
    const a = await claim();
    expect((await putMeta(a.token, bytesOf("x"))).status).toBe(428);
    expect((await putMeta(a.token, bytesOf("x"), "abc")).status).toBe(400);
  });

  it("caps meta at 1 MB (413)", async () => {
    const a = await claim();
    expect((await putMeta(a.token, new Uint8Array(1024 * 1024), "0")).status).toBe(200);
    const big = await putMeta(a.token, new Uint8Array(1024 * 1024 + 1), "1");
    expect(big.status).toBe(413);
    expect(await errorOf(big)).toBe("too_large");
  });

  it("401s without a token", async () => {
    await claim();
    expect((await call("GET", "/v1/meta")).status).toBe(401);
    expect((await call("PUT", "/v1/meta", { headers: { "If-Match": "0" }, body: "x" })).status).toBe(401);
  });
});
