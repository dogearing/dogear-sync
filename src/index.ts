/**
 * dogear-sync — the server half of DogEar's two-Mac sync (protocol v1).
 *
 * It keeps, per device and per sequence number, bytes it cannot read, and
 * the tokens of the Macs allowed to read and write them. It never decrypts
 * or parses content. The protocol is docs/plans/N5-split.md §3 in DogEar's
 * repository; README.md lists the routes.
 *
 * A hand-rolled router: a framework would be the only runtime dependency.
 * Path first, method second, so a known path with the wrong verb is a 405
 * (with `Allow`) rather than a misleading 404.
 */

import { DEVICE_ID_PATTERN } from "./crypto";
import type { Env } from "./env";
import { badRequest, errorResponse, methodNotAllowed, notFound } from "./http";
import { SHA256_PATTERN, handleDeleteAudio, handleGetAudio, handleListAudio, handlePutAudio } from "./routes/audio";
import { handleClaim, handleCreatePairing, handleInfo, handleListDevices, handlePair, handleRevokeDevice } from "./routes/devices";
import {
  handleDeleteOwnLog,
  handleGetLog,
  handleGetSnapshot,
  handleHeads,
  handlePutLog,
  handlePutSnapshot,
  handleRevokedDeleteLog,
  handleRevokedSnapshot,
} from "./routes/log";
import { handleGetMeta, handlePutMeta } from "./routes/meta";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    let response: Response;
    try {
      response = await route(request, env);
    } catch {
      // Nothing about the request is logged or echoed; the client gets a fixed string.
      console.error("unhandled error");
      response = errorResponse(500, "internal_error", "Something went wrong. Please try again.");
    }
    if (request.method === "HEAD") return new Response(null, { status: response.status, headers: response.headers });
    return response;
  },
} satisfies ExportedHandler<Env>;

/** A sequence number: 1 to 999 999 999 999 (twelve digits, as in the R2 keys). */
function parseSeq(segment: string): number | null {
  return /^[1-9]\d{0,11}$/.test(segment) ? Number(segment) : null;
}

const isDevice = (segment: string): boolean => DEVICE_ID_PATTERN.test(segment);

function through(url: URL): number | Response {
  const seq = parseSeq(url.searchParams.get("through") ?? "");
  return seq ?? badRequest("bad_through", "through must be a sequence number (1 or more).");
}

async function route(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const method = request.method;
  // Segments are matched undecoded against strict patterns: nothing here
  // needs decoding, and a stray `%` must stay a 404 rather than a URIError.
  const parts = url.pathname.split("/").slice(1);
  if (parts[0] !== "v1") return notFound();
  const [, a = "", b, c, d] = parts;
  const n = parts.length;

  const only = (allowed: readonly string[], handlers: Record<string, () => Promise<Response>>): Promise<Response> | Response => {
    const handler = handlers[method];
    return handler && allowed.includes(method) ? handler() : methodNotAllowed(allowed);
  };

  if (n === 2) {
    switch (a) {
      case "info":
        return only(["GET"], { GET: () => handleInfo(env) });
      case "claim":
        return only(["POST"], { POST: () => handleClaim(request, env) });
      case "pairings":
        return only(["POST"], { POST: () => handleCreatePairing(request, env) });
      case "pair":
        return only(["POST"], { POST: () => handlePair(request, env) });
      case "devices":
        return only(["GET"], { GET: () => handleListDevices(request, env) });
      case "meta":
        return only(["GET", "PUT"], { GET: () => handleGetMeta(request, env), PUT: () => handlePutMeta(request, env) });
      case "heads":
        return only(["GET"], { GET: () => handleHeads(request, env) });
      case "audio":
        return only(["GET"], { GET: () => handleListAudio(request, env, url) });
      case "log":
        return only(["DELETE"], {
          DELETE: async () => {
            const t = through(url);
            return t instanceof Response ? t : handleDeleteOwnLog(request, env, t);
          },
        });
    }
    return notFound();
  }

  if (n === 3 && b !== undefined) {
    if (a === "devices" && isDevice(b)) return only(["DELETE"], { DELETE: () => handleRevokeDevice(request, env, b) });
    if (a === "log") {
      const seq = parseSeq(b);
      if (seq !== null) return only(["PUT"], { PUT: () => handlePutLog(request, env, seq) });
    }
    if (a === "snapshot") {
      // One path shape, two meanings: PUT takes this device's seq, GET a device id.
      const seq = parseSeq(b);
      if (method === "PUT" && seq !== null) return handlePutSnapshot(request, env, seq);
      if (method === "GET" && isDevice(b)) return handleGetSnapshot(request, env, b);
      if (method !== "PUT" && method !== "GET" && (seq !== null || isDevice(b))) return methodNotAllowed(["GET", "PUT"]);
      return notFound();
    }
    if (a === "audio" && SHA256_PATTERN.test(b)) {
      return only(["GET", "HEAD", "PUT", "DELETE"], {
        GET: () => handleGetAudio(request, env, b, false),
        HEAD: () => handleGetAudio(request, env, b, true),
        PUT: () => handlePutAudio(request, env, b),
        DELETE: () => handleDeleteAudio(request, env, b),
      });
    }
    return notFound();
  }

  if (n === 4 && b !== undefined && c !== undefined) {
    if (a === "log" && isDevice(b)) {
      const seq = parseSeq(c);
      if (seq !== null) return only(["GET"], { GET: () => handleGetLog(request, env, b, seq) });
    }
    if (a === "revoked" && isDevice(b) && c === "log") {
      return only(["DELETE"], {
        DELETE: async () => {
          const t = through(url);
          return t instanceof Response ? t : handleRevokedDeleteLog(request, env, b, t);
        },
      });
    }
    return notFound();
  }

  if (n === 5 && b !== undefined && d !== undefined && a === "revoked" && isDevice(b) && c === "snapshot") {
    const seq = parseSeq(d);
    if (seq !== null) return only(["PUT"], { PUT: () => handleRevokedSnapshot(request, env, b, seq) });
  }
  return notFound();
}
