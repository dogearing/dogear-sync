import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";

import { UNKNOWN_TOKEN, bytesOf, call, claim, errorOf, keys, putLog, sha256Hex, sized, twoDevices, textOf } from "./harness";
import worker from "../src/index";
import type { Env } from "../src/env";

const json = async (r: Response) => (await r.json()) as Record<string, unknown>;
const putSnap = (token: string, seq: number, data: Uint8Array) => call("PUT", `/v1/snapshot/${seq}`, sized(data, token));

describe("PUT /v1/log/{seq}", () => {
  it("appends batch 1, 2, 3 under log/<device>/<12 digits>/<sha256>, recording each digest", async () => {
    const a = await claim();
    const shas: string[] = [];
    for (const seq of [1, 2, 3]) {
      const data = bytesOf(`batch ${seq}`);
      shas.push(await sha256Hex(data));
      const response = await putLog(a.token, seq, data);
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ head: seq });
    }
    expect(await keys("log/")).toEqual([1, 2, 3].map((s) => `log/${a.device_id}/00000000000${s}/${shas[s - 1]}`));
    const { results } = await env.DB.prepare("SELECT seq, sha256 FROM batches ORDER BY seq").all();
    expect(results).toEqual([1, 2, 3].map((seq) => ({ seq, sha256: shas[seq - 1] })));
    const got = await call("GET", `/v1/log/${a.device_id}/2`, { token: a.token });
    expect(got.headers.get("X-DogEar-SHA256")).toBe(shas[1]);
  });

  it("400s without X-DogEar-SHA256 or with a malformed one, before reading anything", async () => {
    const a = await claim();
    const data = bytesOf("one");
    const missing = await call("PUT", "/v1/log/1", sized(data, a.token));
    expect(missing.status).toBe(400);
    expect(await errorOf(missing)).toBe("sha256_required");
    const bad = await call("PUT", "/v1/log/1", sized(data, a.token, { "X-DogEar-SHA256": "abc" }));
    expect(bad.status).toBe(400);
    expect(await errorOf(bad)).toBe("bad_sha256");
    // Uppercase hex is the same digest.
    expect((await putLog(a.token, 1, data, (await sha256Hex(data)).toUpperCase())).status).toBe(200);
  });

  it("400s a body whose SHA-256 is not the header's (checked by R2), and accepts nothing", async () => {
    const a = await claim();
    const response = await putLog(a.token, 1, bytesOf("one"), await sha256Hex(bytesOf("two")));
    expect(response.status).toBe(400);
    expect(await errorOf(response)).toBe("sha256_mismatch");
    expect(await keys("log/")).toEqual([]);
    expect((await json(await call("GET", "/v1/heads", { token: a.token })))[a.device_id]).toBe(0);
  });

  it("never lets a concurrent writer of the same seq replace the accepted batch", async () => {
    const a = await claim();
    const x = bytesOf("bytes X");
    const y = bytesOf("bytes Y");
    const [rx, ry] = await Promise.all([putLog(a.token, 1, x), putLog(a.token, 1, y)]);
    expect([rx.status, ry.status].sort()).toEqual([200, 409]);
    const winner = rx.status === 200 ? "bytes X" : "bytes Y";
    expect(await textOf(await call("GET", `/v1/log/${a.device_id}/1`, { token: a.token }))).toBe(winner);
    // The loser's bytes are gone, and re-putting them later changes nothing.
    expect(await keys("log/")).toHaveLength(1);
    const loser = winner === "bytes X" ? y : x;
    expect((await putLog(a.token, 1, loser)).status).toBe(409);
    expect(await textOf(await call("GET", `/v1/log/${a.device_id}/1`, { token: a.token }))).toBe(winner);
    expect(await keys("log/")).toHaveLength(1);
  });

  it("lets two concurrent writers of the same bytes both succeed, keeping one copy", async () => {
    const a = await claim();
    const data = bytesOf("same");
    const statuses = await Promise.all([putLog(a.token, 1, data), putLog(a.token, 1, data)].map((p) => p.then((r) => r.status)));
    expect(statuses).toEqual([200, 200]);
    expect(await keys("log/")).toHaveLength(1);
  });

  it("409s a gap with the head in the body, and stores nothing", async () => {
    const a = await claim();
    let response = await putLog(a.token, 2, bytesOf("too soon"));
    expect(response.status).toBe(409);
    expect(await json(response)).toMatchObject({ head: 0 });
    await putLog(a.token, 1, bytesOf("one"));
    response = await putLog(a.token, 5, bytesOf("too soon"));
    expect(response.status).toBe(409);
    expect(await json(response)).toMatchObject({ head: 1 });
    expect((await env.BLOBS.list({ prefix: "log/" })).objects).toHaveLength(1);
  });

  it("is idempotent for the same bytes (200), and 409s different bytes for an accepted seq", async () => {
    const a = await claim();
    await putLog(a.token, 1, bytesOf("one"));
    await putLog(a.token, 2, bytesOf("two"));
    const same = await putLog(a.token, 1, bytesOf("one"));
    expect(same.status).toBe(200);
    expect(await json(same)).toEqual({ head: 2 });
    const different = await putLog(a.token, 1, bytesOf("ONE"));
    expect(different.status).toBe(409);
    expect(await json(different)).toMatchObject({ head: 2 });
    const longer = await putLog(a.token, 2, bytesOf("two "));
    expect(longer.status).toBe(409);
    expect(await textOf(await call("GET", `/v1/log/${a.device_id}/1`, { token: a.token }))).toBe("one");
  });

  it("caps a batch at 8 MB (413), by Content-Length or by counting", async () => {
    const a = await claim();
    expect((await putLog(a.token, 1, new Uint8Array(8 * 1024 * 1024))).status).toBe(200);
    expect((await putLog(a.token, 2, new Uint8Array(8 * 1024 * 1024 + 1))).status).toBe(413);
    // No Content-Length: the reader stops at the cap.
    let pulled = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(c) {
        if (pulled++ === 12) return c.close();
        c.enqueue(new Uint8Array(1024 * 1024));
      },
    });
    const response = await call("PUT", "/v1/log/2", { token: a.token, body: stream, headers: { "X-DogEar-SHA256": "c".repeat(64) } });
    expect(response.status).toBe(413);
    expect((await json(await call("GET", "/v1/heads", { token: a.token })))[a.device_id]).toBe(1);
  });

  it("accepts an empty batch", async () => {
    const a = await claim();
    expect((await putLog(a.token, 1, new Uint8Array(0))).status).toBe(200);
  });

  it("401s an unknown or revoked token", async () => {
    const [a, b] = await twoDevices();
    expect((await putLog(UNKNOWN_TOKEN, 1, bytesOf("x"))).status).toBe(401);
    await call("DELETE", `/v1/devices/${b.device_id}`, { token: a.token });
    expect((await putLog(b.token, 1, bytesOf("x"))).status).toBe(401);
  });
});

describe("GET /v1/heads and GET /v1/log/{device}/{seq}", () => {
  it("any live device reads every device's heads and batches, byte for byte", async () => {
    const [a, b] = await twoDevices();
    const data = crypto.getRandomValues(new Uint8Array(4096));
    await putLog(a.token, 1, data);
    const heads = await call("GET", "/v1/heads", { token: b.token });
    expect(heads.status).toBe(200);
    expect(await heads.json()).toEqual({ [a.device_id]: 1, [b.device_id]: 0 });
    const got = await call("GET", `/v1/log/${a.device_id}/1`, { token: b.token });
    expect(got.status).toBe(200);
    expect(got.headers.get("Content-Length")).toBe("4096");
    expect(new Uint8Array(await got.arrayBuffer())).toEqual(data);
  });

  it("404s a batch past the head and an unknown device; 401s without a token", async () => {
    const a = await claim();
    await putLog(a.token, 1, bytesOf("one"));
    expect((await call("GET", `/v1/log/${a.device_id}/2`, { token: a.token })).status).toBe(404);
    expect((await call("GET", `/v1/log/${"e".repeat(32)}/1`, { token: a.token })).status).toBe(404);
    expect((await call("GET", `/v1/log/${a.device_id}/1`)).status).toBe(401);
    expect((await call("GET", "/v1/heads")).status).toBe(401);
  });
});

describe("snapshots and DELETE /v1/log?through=", () => {
  async function fiveBatches() {
    const [a, b] = await twoDevices();
    for (let seq = 1; seq <= 5; seq++) await putLog(a.token, seq, bytesOf(`batch ${seq}`));
    return [a, b] as const;
  }

  it("uploads a snapshot, reads it back with X-DogEar-Through, and keeps the latest and the one before", async () => {
    const [a, b] = await fiveBatches();
    expect((await call("GET", `/v1/snapshot/${a.device_id}`, { token: b.token })).status).toBe(404);
    const first = await putSnap(a.token, 3, bytesOf("through three"));
    expect(first.status).toBe(200);
    expect(await first.json()).toEqual({ through: 3 });
    let got = await call("GET", `/v1/snapshot/${a.device_id}`, { token: b.token });
    expect(got.status).toBe(200);
    expect(got.headers.get("X-DogEar-Through")).toBe("3");
    expect(await textOf(got)).toBe("through three");

    expect((await putSnap(a.token, 5, bytesOf("through five"))).status).toBe(200);
    got = await call("GET", `/v1/snapshot/${a.device_id}`, { token: b.token });
    expect(got.headers.get("X-DogEar-Through")).toBe("5");
    expect(await textOf(got)).toBe("through five");
    // The one replaced stays (a GET that read the old row still finds it)...
    const afterTwo = await keys("snap/");
    expect(afterTwo).toHaveLength(2);
    expect(afterTwo.every((k) => k.startsWith(`snap/${a.device_id}/`))).toBe(true);
    // ...until the next replace.
    expect((await putSnap(a.token, 5, bytesOf("five again"))).status).toBe(200);
    const afterThree = await keys("snap/");
    expect(afterThree).toHaveLength(2);
    expect(afterThree.some((k) => k.startsWith(`snap/${a.device_id}/3/`))).toBe(false);
    expect(await textOf(await call("GET", `/v1/snapshot/${a.device_id}`, { token: b.token }))).toBe("five again");
  });

  it("leaves no orphan when concurrent snapshots race", async () => {
    const [a] = await fiveBatches();
    const results = await Promise.all([3, 4, 5, 4, 3].map((seq) => putSnap(a.token, seq, bytesOf(`snap ${seq}`)).then((r) => r.status)));
    expect(results).toContain(200);
    const row = await env.DB.prepare("SELECT snapshot_key, snapshot_prev_key, snapshot_through FROM heads WHERE device_id = ?1")
      .bind(a.device_id)
      .first<{ snapshot_key: string; snapshot_prev_key: string | null; snapshot_through: number }>();
    const expected = [row!.snapshot_key, row!.snapshot_prev_key].filter((k): k is string => k !== null).sort();
    expect((await keys("snap/")).sort()).toEqual(expected);
    expect(await textOf(await call("GET", `/v1/snapshot/${a.device_id}`, { token: a.token }))).toBe(`snap ${row!.snapshot_through}`);
  });

  it("checks a snapshot against X-DogEar-SHA256 when one is sent", async () => {
    const [a] = await fiveBatches();
    const data = bytesOf("snapshot");
    const bad = await call("PUT", "/v1/snapshot/5", sized(data, a.token, { "X-DogEar-SHA256": await sha256Hex(bytesOf("other")) }));
    expect(bad.status).toBe(400);
    expect(await errorOf(bad)).toBe("sha256_mismatch");
    expect(await keys("snap/")).toEqual([]);
    const good = await call("PUT", "/v1/snapshot/5", sized(data, a.token, { "X-DogEar-SHA256": await sha256Hex(data) }));
    expect(good.status).toBe(200);
  });

  it("409s a snapshot past the head or older than the current one", async () => {
    const [a] = await fiveBatches();
    let response = await putSnap(a.token, 6, bytesOf("future"));
    expect(response.status).toBe(409);
    expect(await json(response)).toMatchObject({ head: 5 });
    await putSnap(a.token, 4, bytesOf("four"));
    response = await putSnap(a.token, 3, bytesOf("older"));
    expect(response.status).toBe(409);
    expect(await json(response)).toMatchObject({ head: 5, snapshot_through: 4 });
  });

  it("411s a snapshot without Content-Length, 413s one over 95 MB without reading it", async () => {
    const [a] = await fiveBatches();
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(bytesOf("x"));
        c.close();
      },
    });
    expect((await call("PUT", "/v1/snapshot/5", { token: a.token, body: stream })).status).toBe(411);
    const request = new Request("https://x/v1/snapshot/5", { method: "PUT", body: bytesOf("x") });
    const huge = await call("PUT", "/v1/snapshot/5", {
      token: a.token,
      body: request.body,
      headers: { "Content-Length": String(95 * 1024 * 1024 + 1) },
    });
    expect(huge.status).toBe(413);
    expect((await env.BLOBS.list({ prefix: "snap/" })).objects).toHaveLength(0);
  });

  // Over real HTTP the runtime frames the body by Content-Length, so a body
  // shorter than it cannot arrive; this only proves nothing is kept. The
  // body is piped natively (no byte counting in JavaScript, for CPU), so the
  // Worker learns of it only as a failed R2 put: a 500. Miniflare's R2
  // simulator also prints two "Network connection lost" uncaught exceptions
  // for the aborted upload; the test passes and vitest exits 0.
  it("refuses a body shorter than its Content-Length and keeps nothing", async () => {
    const [a] = await fiveBatches();
    const response = await call("PUT", "/v1/snapshot/5", { token: a.token, body: bytesOf("abc"), headers: { "Content-Length": "10" } });
    expect(response.status).toBe(500);
    expect((await env.BLOBS.list({ prefix: "snap/" })).objects).toHaveLength(0);
    expect((await call("GET", `/v1/snapshot/${a.device_id}`, { token: a.token })).status).toBe(404);
  });

  it("streams a large snapshot (24 MB, in 64 KB chunks) through to R2 intact", async () => {
    const [a] = await fiveBatches();
    const chunk = 64 * 1024;
    const chunks = 384;
    let sent = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(c) {
        if (sent === chunks) return c.close();
        c.enqueue(new Uint8Array(chunk).fill(sent % 251));
        sent++;
      },
    });
    const response = await call("PUT", "/v1/snapshot/5", {
      token: a.token,
      body: stream,
      headers: { "Content-Length": String(chunk * chunks) },
    });
    expect(response.status).toBe(200);
    const got = new Uint8Array(await (await call("GET", `/v1/snapshot/${a.device_id}`, { token: a.token })).arrayBuffer());
    expect(got.byteLength).toBe(chunk * chunks);
    expect(got[chunk * 100]).toBe(100);
  });

  it("deletes its own batches through a snapshot; they then read 410 and re-puts of them 410", async () => {
    const [a, b] = await fiveBatches();
    await putSnap(a.token, 3, bytesOf("through three"));
    const response = await call("DELETE", "/v1/log?through=3", { token: a.token });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ through: 3 });
    for (const seq of [1, 2, 3]) {
      const got = await call("GET", `/v1/log/${a.device_id}/${seq}`, { token: b.token });
      expect([seq, got.status]).toEqual([seq, 410]);
    }
    expect((await call("GET", `/v1/log/${a.device_id}/4`, { token: b.token })).status).toBe(200);
    expect((await env.BLOBS.list({ prefix: `log/${a.device_id}/` })).objects).toHaveLength(2);
    expect((await putLog(a.token, 2, bytesOf("batch 2"))).status).toBe(410);
    // The head is unchanged and appending goes on.
    expect((await putLog(a.token, 6, bytesOf("batch 6"))).status).toBe(200);
    // Deleting again, or less, is a no-op.
    expect((await call("DELETE", "/v1/log?through=2", { token: a.token })).status).toBe(200);
  });

  it("finishes a delete that was cut short: the floor rises only after R2 is clean", async () => {
    const [a, b] = await fiveBatches();
    await putSnap(a.token, 4, bytesOf("through four"));
    // An orphan a crashed upload left behind is swept too.
    await env.BLOBS.put(`log/${a.device_id}/000000000002/${"0".repeat(64)}`, "orphan");
    const failing = {
      ...env,
      BLOBS: new Proxy(env.BLOBS, {
        get(target, prop) {
          if (prop === "delete") return () => Promise.reject(new Error("R2 delete failed"));
          const value = Reflect.get(target, prop);
          return typeof value === "function" ? value.bind(target) : value;
        },
      }),
    } as Env;
    const request = new Request("https://x/v1/log?through=4", { method: "DELETE", headers: { Authorization: `Bearer ${a.token}` } });
    expect((await worker.fetch(request, failing)).status).toBe(500);
    // Nothing was marked deleted, so readers still get the batches...
    expect((await call("GET", `/v1/log/${a.device_id}/2`, { token: b.token })).status).toBe(200);
    // ...and the retry really deletes them.
    expect((await call("DELETE", "/v1/log?through=4", { token: a.token })).status).toBe(200);
    expect(await keys(`log/${a.device_id}/`)).toEqual([expect.stringMatching(new RegExp(`^log/${a.device_id}/000000000005/`))]);
    expect((await call("GET", `/v1/log/${a.device_id}/4`, { token: b.token })).status).toBe(410);
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM batches").first<{ n: number }>())!.n).toBe(1);
  });

  it("409s deleting past (or without) a snapshot", async () => {
    const [a] = await fiveBatches();
    let response = await call("DELETE", "/v1/log?through=2", { token: a.token });
    expect(response.status).toBe(409);
    expect(await json(response)).toMatchObject({ head: 5, snapshot_through: null });
    await putSnap(a.token, 2, bytesOf("two"));
    response = await call("DELETE", "/v1/log?through=3", { token: a.token });
    expect(response.status).toBe(409);
    expect(await json(response)).toMatchObject({ head: 5, snapshot_through: 2 });
    expect((await call("GET", `/v1/log/${a.device_id}/1`, { token: a.token })).status).toBe(200);
  });

  it("400s a missing or malformed through; 401s without a token", async () => {
    const [a] = await fiveBatches();
    for (const q of ["", "?through=", "?through=0", "?through=x", "?through=-1"]) {
      expect([q, (await call("DELETE", `/v1/log${q}`, { token: a.token })).status]).toEqual([q, 400]);
    }
    expect((await call("DELETE", "/v1/log?through=1")).status).toBe(401);
    expect((await putSnap(UNKNOWN_TOKEN, 1, bytesOf("x"))).status).toBe(401);
    expect((await call("GET", `/v1/snapshot/${a.device_id}`)).status).toBe(401);
  });
});

describe("/v1/revoked/{device}/…: cleaning up after a revoked Mac", () => {
  it("refuses (403) while the target is still live, for both routes", async () => {
    const [a, b] = await twoDevices();
    await putLog(b.token, 1, bytesOf("b1"));
    const snap = await call("PUT", `/v1/revoked/${b.device_id}/snapshot/1`, sized(bytesOf("s"), a.token));
    expect(snap.status).toBe(403);
    expect(await errorOf(snap)).toBe("not_revoked");
    const del = await call("DELETE", `/v1/revoked/${b.device_id}/log?through=1`, { token: a.token });
    expect(del.status).toBe(403);
    // Not even on itself.
    expect((await call("DELETE", `/v1/revoked/${a.device_id}/log?through=1`, { token: a.token })).status).toBe(403);
    expect((await call("GET", `/v1/log/${b.device_id}/1`, { token: a.token })).status).toBe(200);
  });

  it("lets a live Mac compact and delete a revoked Mac's batches", async () => {
    const [a, b] = await twoDevices();
    for (let seq = 1; seq <= 4; seq++) await putLog(b.token, seq, bytesOf(`b${seq}`));
    await call("DELETE", `/v1/devices/${b.device_id}`, { token: a.token });

    const snap = await call("PUT", `/v1/revoked/${b.device_id}/snapshot/4`, sized(bytesOf("b through 4"), a.token));
    expect(snap.status).toBe(200);
    const got = await call("GET", `/v1/snapshot/${b.device_id}`, { token: a.token });
    expect(got.headers.get("X-DogEar-Through")).toBe("4");
    expect(await textOf(got)).toBe("b through 4");

    const del = await call("DELETE", `/v1/revoked/${b.device_id}/log?through=4`, { token: a.token });
    expect(del.status).toBe(200);
    expect((await call("GET", `/v1/log/${b.device_id}/4`, { token: a.token })).status).toBe(410);
    expect((await env.BLOBS.list({ prefix: `log/${b.device_id}/` })).objects).toHaveLength(0);
  });

  it("finishes a revoked Mac's cleanup that was cut short", async () => {
    const [a, b] = await twoDevices();
    for (let seq = 1; seq <= 3; seq++) await putLog(b.token, seq, bytesOf(`b${seq}`));
    await call("DELETE", `/v1/devices/${b.device_id}`, { token: a.token });
    const failing = {
      ...env,
      BLOBS: new Proxy(env.BLOBS, {
        get(target, prop) {
          if (prop === "delete") return () => Promise.reject(new Error("R2 delete failed"));
          const value = Reflect.get(target, prop);
          return typeof value === "function" ? value.bind(target) : value;
        },
      }),
    } as Env;
    const path = `https://x/v1/revoked/${b.device_id}/log?through=3`;
    expect((await worker.fetch(new Request(path, { method: "DELETE", headers: { Authorization: `Bearer ${a.token}` } }), failing)).status).toBe(500);
    expect((await call("DELETE", `/v1/revoked/${b.device_id}/log?through=3`, { token: a.token })).status).toBe(200);
    expect(await keys(`log/${b.device_id}/`)).toEqual([]);
  });

  it("deletes a revoked Mac's batches without a snapshot, but not past its head (409)", async () => {
    const [a, b] = await twoDevices();
    for (let seq = 1; seq <= 3; seq++) await putLog(b.token, seq, bytesOf(`b${seq}`));
    await call("DELETE", `/v1/devices/${b.device_id}`, { token: a.token });
    const past = await call("DELETE", `/v1/revoked/${b.device_id}/log?through=4`, { token: a.token });
    expect(past.status).toBe(409);
    expect(await json(past)).toMatchObject({ head: 3 });
    expect((await call("DELETE", `/v1/revoked/${b.device_id}/log?through=2`, { token: a.token })).status).toBe(200);
    expect((await call("GET", `/v1/log/${b.device_id}/3`, { token: a.token })).status).toBe(200);
  });

  it("401s a revoked caller and 404s an unknown target", async () => {
    const [a, b] = await twoDevices();
    await putLog(a.token, 1, bytesOf("a1"));
    await call("DELETE", `/v1/devices/${b.device_id}`, { token: a.token });
    await call("DELETE", `/v1/devices/${a.device_id}`, { token: a.token });
    // Both are revoked now: neither can clean up the other.
    expect((await call("DELETE", `/v1/revoked/${a.device_id}/log?through=1`, { token: b.token })).status).toBe(401);
    expect((await call("DELETE", `/v1/revoked/${a.device_id}/log?through=1`, { token: a.token })).status).toBe(401);
  });

  it("404s an unknown target device", async () => {
    const a = await claim();
    expect((await call("DELETE", `/v1/revoked/${"d".repeat(32)}/log?through=1`, { token: a.token })).status).toBe(404);
    expect((await call("PUT", `/v1/revoked/${"d".repeat(32)}/snapshot/1`, sized(bytesOf("x"), a.token))).status).toBe(404);
  });
});
