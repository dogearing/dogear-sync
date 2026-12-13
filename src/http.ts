/**
 * Response helpers and capped body readers.
 *
 * Deliberately absent: CORS. Only DogEar on a Mac calls this server, never a
 * web page, so no response carries an `Access-Control-*` header.
 */

const SECURITY_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};

function headersWith(contentType: string | null, extra?: HeadersInit): Headers {
  const headers = new Headers(SECURITY_HEADERS);
  if (contentType) headers.set("Content-Type", contentType);
  if (extra) for (const [k, v] of new Headers(extra)) headers.set(k, v);
  return headers;
}

export function json(body: unknown, status = 200, extra?: HeadersInit): Response {
  return new Response(JSON.stringify(body), { status, headers: headersWith("application/json; charset=utf-8", extra) });
}

/** Opaque bytes, exactly as stored. */
export function bytes(body: ReadableStream | ArrayBuffer | Uint8Array | null, size: number, extra?: HeadersInit): Response {
  const headers = headersWith("application/octet-stream", extra);
  headers.set("Content-Length", String(size));
  return new Response(body, { status: 200, headers });
}

/** The uniform error envelope: `{ ok: false, error, message, ...fields }`. */
export function errorResponse(
  status: number,
  error: string,
  message: string,
  fields?: Record<string, unknown>,
  extra?: HeadersInit,
): Response {
  return json({ ok: false, error, message, ...fields }, status, extra);
}

export const notFound = (message = "No route matches this request."): Response => errorResponse(404, "not_found", message);

export function methodNotAllowed(allow: readonly string[]): Response {
  return errorResponse(405, "method_not_allowed", `This route accepts ${allow.join(", ")} only.`, undefined, {
    Allow: allow.join(", "),
  });
}

export const badRequest = (error: string, message: string): Response => errorResponse(400, error, message);

export function tooLarge(cap: number): Response {
  return errorResponse(413, "too_large", `The body is larger than ${cap} bytes.`, { max_bytes: cap });
}

/** `Content-Length` as a number, or null when absent; NaN when malformed. */
export function contentLength(request: Request): number | null {
  const raw = request.headers.get("Content-Length");
  if (raw === null) return null;
  return /^\d{1,15}$/.test(raw.trim()) ? Number(raw.trim()) : Number.NaN;
}

/**
 * Reads the whole body into memory, refusing (413) as soon as it passes `cap`.
 * Only for small bodies (a log batch, meta, a JSON request): snapshots and
 * recordings are streamed to R2 instead (see r2.ts).
 */
export async function readCapped(request: Request, cap: number): Promise<Uint8Array | Response> {
  const declared = contentLength(request);
  if (declared !== null && (Number.isNaN(declared) || declared > cap)) {
    return Number.isNaN(declared) ? badRequest("bad_length", "Content-Length is not a number.") : tooLarge(cap);
  }
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > cap) {
      await reader.cancel();
      return tooLarge(cap);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}

/** A small JSON object body (claim, pair). Anything else is a 400. */
export async function readJsonObject(request: Request, cap = 16 * 1024): Promise<Record<string, unknown> | Response> {
  const body = await readCapped(request, cap);
  if (body instanceof Response) return body;
  try {
    const value: unknown = JSON.parse(new TextDecoder().decode(body));
    if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
  } catch {
    // fall through
  }
  return badRequest("bad_json", "The body must be a JSON object.");
}
