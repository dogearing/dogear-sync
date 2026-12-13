import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";

import { UNKNOWN_TOKEN, bytesOf, call, claim, errorOf, sha256Hex, sized, twoDevices } from "./harness";

const putAudio = (token: string, sha: string, data: Uint8Array) => call("PUT", `/v1/audio/${sha}`, sized(data, token));

describe("PUT /v1/audio/{sha256}", () => {
  it("stores ciphertext under audio/<sha256> when the hash matches", async () => {
    const a = await claim();
    const data = crypto.getRandomValues(new Uint8Array(60_000));
    const sha = await sha256Hex(data);
    const response = await putAudio(a.token, sha, data);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ sha256: sha, size: 60_000 });
    expect((await env.BLOBS.head(`audio/${sha}`))!.size).toBe(60_000);
  });

  it("400s a body whose SHA-256 is not the one in the path, and keeps nothing", async () => {
    const a = await claim();
    const sha = await sha256Hex(bytesOf("the real recording"));
    const response = await putAudio(a.token, sha, bytesOf("something else"));
    expect(response.status).toBe(400);
    expect(await errorOf(response)).toBe("sha256_mismatch");
    expect(await env.BLOBS.head(`audio/${sha}`)).toBeNull();
    expect((await call("GET", "/v1/audio", { token: a.token }).then((r) => r.json()))).toEqual([]);
  });

  it("is idempotent: the same recording again is a 200", async () => {
    const a = await claim();
    const data = bytesOf("clip");
    const sha = await sha256Hex(data);
    expect((await putAudio(a.token, sha, data)).status).toBe(200);
    expect((await putAudio(a.token, sha, data)).status).toBe(200);
    expect(await (await call("GET", "/v1/audio", { token: a.token })).json()).toHaveLength(1);
  });

  it("411s without Content-Length, 404s an uppercase or short hash, 401s without a token", async () => {
    const a = await claim();
    const data = bytesOf("clip");
    const sha = await sha256Hex(data);
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(data);
        c.close();
      },
    });
    expect((await call("PUT", `/v1/audio/${sha}`, { token: a.token, body: stream })).status).toBe(411);
    expect((await putAudio(a.token, sha.toUpperCase(), data)).status).toBe(404);
    expect((await putAudio(a.token, sha.slice(1), data)).status).toBe(404);
    expect((await putAudio(UNKNOWN_TOKEN, sha, data)).status).toBe(401);
  });

  it("413s a recording over 95 MB without reading it", async () => {
    const a = await claim();
    const sha = "b".repeat(64);
    const response = await call("PUT", `/v1/audio/${sha}`, {
      token: a.token,
      body: bytesOf("x"),
      headers: { "Content-Length": String(95 * 1024 * 1024 + 1) },
    });
    expect(response.status).toBe(413);
    expect(await env.BLOBS.head(`audio/${sha}`)).toBeNull();
  });
});

describe("an R2 object without its D1 row", () => {
  it("reads as absent (HEAD/GET 404, not listed), and the next PUT writes the row", async () => {
    const a = await claim();
    const data = bytesOf("orphaned recording");
    const sha = await sha256Hex(data);
    // As if the put succeeded and recording the row failed.
    await env.BLOBS.put(`audio/${sha}`, data, { sha256: sha });
    expect((await call("HEAD", `/v1/audio/${sha}`, { token: a.token })).status).toBe(404);
    expect((await call("GET", `/v1/audio/${sha}`, { token: a.token })).status).toBe(404);
    expect(await (await call("GET", "/v1/audio", { token: a.token })).json()).toEqual([]);
    // The Mac uploads it again: R2 already verified these bytes, so the row is written.
    const put = await putAudio(a.token, sha, data);
    expect(put.status).toBe(200);
    expect((await call("HEAD", `/v1/audio/${sha}`, { token: a.token })).status).toBe(200);
    expect(await (await call("GET", "/v1/audio", { token: a.token })).json()).toHaveLength(1);
  });

  it("uploads normally over an object R2 holds without a checksum", async () => {
    const a = await claim();
    const data = bytesOf("clip");
    const sha = await sha256Hex(data);
    await env.BLOBS.put(`audio/${sha}`, "not these bytes");
    expect((await putAudio(a.token, sha, data)).status).toBe(200);
    const got = await call("GET", `/v1/audio/${sha}`, { token: a.token });
    expect(new TextDecoder().decode(await got.arrayBuffer())).toBe("clip");
  });
});

describe("GET / HEAD / DELETE /v1/audio/{sha256}", () => {
  it("reads it back, answers HEAD without a body, deletes it", async () => {
    const [a, b] = await twoDevices();
    const data = crypto.getRandomValues(new Uint8Array(2048));
    const sha = await sha256Hex(data);
    await putAudio(a.token, sha, data);

    const head = await call("HEAD", `/v1/audio/${sha}`, { token: b.token });
    expect(head.status).toBe(200);
    expect(head.headers.get("Content-Length")).toBe("2048");
    expect(head.body).toBeNull();

    const got = await call("GET", `/v1/audio/${sha}`, { token: b.token });
    expect(got.status).toBe(200);
    expect(new Uint8Array(await got.arrayBuffer())).toEqual(data);

    const del = await call("DELETE", `/v1/audio/${sha}`, { token: b.token });
    expect(del.status).toBe(200);
    expect(await del.json()).toEqual({ sha256: sha, deleted: true });
    expect((await call("HEAD", `/v1/audio/${sha}`, { token: a.token })).status).toBe(404);
    expect((await call("GET", `/v1/audio/${sha}`, { token: a.token })).status).toBe(404);
    expect((await call("DELETE", `/v1/audio/${sha}`, { token: a.token })).status).toBe(404);
    expect(await (await call("GET", "/v1/audio", { token: a.token })).json()).toEqual([]);
  });

  it("401s each without a token", async () => {
    await claim();
    const sha = "a".repeat(64);
    for (const m of ["GET", "HEAD", "DELETE"]) expect([m, (await call(m, `/v1/audio/${sha}`)).status]).toEqual([m, 401]);
  });
});

describe("GET /v1/audio?after=&limit=", () => {
  it("lists by sha256, in pages", async () => {
    const a = await claim();
    const shas: string[] = [];
    for (let i = 0; i < 5; i++) {
      const data = bytesOf(`clip ${i}`);
      const sha = await sha256Hex(data);
      shas.push(sha);
      await putAudio(a.token, sha, data);
    }
    shas.sort();
    const page1 = (await (await call("GET", "/v1/audio?limit=2", { token: a.token })).json()) as Array<Record<string, unknown>>;
    expect(page1.map((r) => r.sha256)).toEqual(shas.slice(0, 2));
    expect(Object.keys(page1[0]!).sort()).toEqual(["sha256", "size", "uploaded_ms"]);
    expect(page1[0]!.size).toBe(6);
    const page2 = (await (await call("GET", `/v1/audio?after=${shas[1]}&limit=2`, { token: a.token })).json()) as Array<{ sha256: string }>;
    expect(page2.map((r) => r.sha256)).toEqual(shas.slice(2, 4));
    const page3 = (await (await call("GET", `/v1/audio?after=${shas[3]}`, { token: a.token })).json()) as Array<{ sha256: string }>;
    expect(page3.map((r) => r.sha256)).toEqual(shas.slice(4));
  });

  it("400s a bad after or limit; 401s without a token", async () => {
    const a = await claim();
    for (const q of ["?after=xyz", "?limit=0", "?limit=1001", "?limit=abc"]) {
      expect([q, (await call("GET", `/v1/audio${q}`, { token: a.token })).status]).toEqual([q, 400]);
    }
    expect((await call("GET", "/v1/audio")).status).toBe(401);
  });
});
