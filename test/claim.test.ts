import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";

import { LABEL_A, SETUP_CODE, call, claim, errorOf, postJson } from "./harness";

describe("POST /v1/claim", () => {
  it("claims once: a device id, a 256-bit base64url token, and only the token's hash stored", async () => {
    const response = await postJson("/v1/claim", { setup_code: SETUP_CODE, device_label: LABEL_A });
    expect(response.status).toBe(200);
    const body = (await response.json()) as { device_id: string; token: string };
    expect(Object.keys(body).sort()).toEqual(["device_id", "token"]);
    expect(body.device_id).toMatch(/^[0-9a-f]{32}$/);
    expect(body.token).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const row = await env.DB.prepare("SELECT * FROM devices").first<Record<string, unknown>>();
    expect(row!.device_label).toBe(LABEL_A);
    expect(JSON.stringify(row)).not.toContain(body.token);
    const hash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body.token))), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("");
    expect(row!.token_hash).toBe(hash);
  });

  it("409s the second claim, even with the right code", async () => {
    await claim();
    const response = await postJson("/v1/claim", { setup_code: SETUP_CODE, device_label: LABEL_A });
    expect(response.status).toBe(409);
    expect(await errorOf(response)).toBe("already_claimed");
  });

  it("lets exactly one of two simultaneous claims win", async () => {
    const results = await Promise.all(
      [0, 1, 2].map(() => postJson("/v1/claim", { setup_code: SETUP_CODE, device_label: LABEL_A }).then((r) => r.status)),
    );
    expect(results.sort()).toEqual([200, 409, 409]);
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM devices").first<{ n: number }>())!.n).toBe(1);
  });

  it("403s a wrong setup code (any length) and stays unclaimed", async () => {
    for (const code of ["", "x", SETUP_CODE.slice(0, -1), `${SETUP_CODE}x`, SETUP_CODE.toUpperCase(), 42]) {
      const response = await postJson("/v1/claim", { setup_code: code, device_label: LABEL_A });
      expect([code, response.status]).toEqual([code, 403]);
    }
    expect(await (await call("GET", "/v1/info")).json()).toEqual({ protocol: 1, claimed: false });
  });

  it("accepts the code with surrounding whitespace (a paste)", async () => {
    const response = await postJson("/v1/claim", { setup_code: ` ${SETUP_CODE}\n`, device_label: LABEL_A });
    expect(response.status).toBe(200);
  });

  it("refuses (503) while SETUP_CODE is missing or shorter than 43 characters", async () => {
    for (const secret of [undefined, "", "short", "x".repeat(42), `  ${"x".repeat(41)}  `]) {
      const response = await call("POST", "/v1/claim", {
        body: JSON.stringify({ setup_code: secret ?? "", device_label: LABEL_A }),
        env: { SETUP_CODE: secret },
      });
      expect([secret, response.status]).toEqual([secret, 503]);
      expect(await errorOf(response)).toBe("setup_code_missing");
    }
    // Exactly 43 is enough.
    const code = "y".repeat(43);
    const ok = await call("POST", "/v1/claim", { body: JSON.stringify({ setup_code: code, device_label: LABEL_A }), env: { SETUP_CODE: code } });
    expect(ok.status).toBe(200);
  });

  it("400s a label that is not base64, and a body that is not JSON", async () => {
    for (const label of ["", "has space", "名字", "a".repeat(4097), 7, null]) {
      const response = await postJson("/v1/claim", { setup_code: SETUP_CODE, device_label: label });
      expect([label, response.status]).toEqual([label, 400]);
    }
    expect((await call("POST", "/v1/claim", { body: "nope" })).status).toBe(400);
    expect((await call("POST", "/v1/claim", { body: "[1]" })).status).toBe(400);
    expect((await call("POST", "/v1/claim", { body: "x".repeat(17 * 1024) })).status).toBe(413);
    expect(await (await call("GET", "/v1/info")).json()).toEqual({ protocol: 1, claimed: false });
  });

  it("stores the label exactly as given (url-safe or padded base64)", async () => {
    const label = "-_-_AA==";
    await claim(label);
    expect((await env.DB.prepare("SELECT device_label FROM devices").first<{ device_label: string }>())!.device_label).toBe(label);
  });
});
