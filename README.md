# dogear-sync

The server half of [DogEar](https://dogearing.com)'s two-Mac sync. You deploy it into **your own**
Cloudflare account; your Macs talk to it and to nothing else. It keeps, for each Mac and each batch
number, bytes it cannot read, and the tokens of the Macs allowed to read and write them. It never
decrypts or parses anything: encryption, signatures and formats are inside the bytes, made and checked
by your Macs.

One Cloudflare Worker, one R2 bucket (`BLOBS`), one D1 database (`DB`), zero runtime dependencies.

## Deploy

<!-- TODO: replace OWNER with the GitHub account once the public repository exists. -->
[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/OWNER/dogear-sync)

1. In DogEar, choose to set up sync on your own Cloudflare. DogEar shows a
   **setup code**.
2. Press the button above. Cloudflare creates the Worker, the bucket and the database in your account,
   and runs the database migrations (`npm run deploy` runs `wrangler d1 migrations apply DB --remote`
   before `wrangler deploy`).
3. When the form asks for `SETUP_CODE`, paste the code DogEar shows. Do not make one up. The server
   refuses a code shorter than 43 characters, and can be claimed with it only once.
4. Give DogEar the Worker's address (`https://dogear-sync.<your-subdomain>.workers.dev`). The Mac
   claims the server with the setup code; after that, the code is no longer used.
5. To add another Mac, make a pairing code on a Mac that already syncs (`ABCD-EFGH-JKLM-NPQR`), and
   type it on the new one. It works once and lasts 10 minutes. Its first group finds the code; the rest
   is its secret, which the server keeps only as a hash. Five wrong secrets void that code (and only
   that one); a code nobody made counts against nothing.

## What the server sees

Your Macs encrypt everything before it leaves them. The Worker, and Cloudflare, can see:

- **sizes**: how many bytes each batch, snapshot and recording is;
- **times**: when each Mac was added, and when each recording was uploaded (and, like any web
  server, when requests arrive);
- **how many Macs** there are, which are revoked, and how many batches each has sent.

They cannot see what was said, the names of your Macs (each label is encrypted by the Mac), the names
of the people in your conversations, or anything in the shared meta document (encrypted keys). The
server stores tokens only as SHA-256 hashes.

Request logs are off: observability and Logpush are disabled in `wrangler.toml`, and
`scripts/wrangler-config.test.mjs` fails if either is turned on or a binding is added. Cloudflare still
keeps its default aggregate analytics for the Worker (request counts), as for any Worker.

## Delete everything

In the Cloudflare dashboard of your account:

1. **Workers & Pages** → `dogear-sync` → Settings → Delete.
2. **R2** → the bucket (`dogear-sync` unless you renamed it) → empty it, then delete it.
3. **D1** → the database (`dogear-sync` unless you renamed it) → Settings → Delete.

Or with Wrangler, logged in to your account:

```sh
npx wrangler delete dogear-sync
npx wrangler r2 bucket delete dogear-sync      # empty it first: R2 refuses to delete a bucket with objects
npx wrangler d1 delete dogear-sync
```

Your Macs keep their own copies; deleting the server only stops sync.

## Protocol v1

All routes except `/v1/info`, `/v1/claim` and `/v1/pair` need `Authorization: Bearer <device token>`;
an unknown or revoked token gets 401. Errors are `{"ok":false,"error":"…","message":"…"}`, plus
`head` on a 409 about the log. Bodies of batches, snapshots, meta and recordings are opaque bytes
(`application/octet-stream`).

| Route | |
|---|---|
| `GET /v1/info` | `{"protocol":1,"claimed":bool}` |
| `POST /v1/claim` | `{"setup_code","device_label"}` → `{"device_id","token"}`. 409 once claimed, 403 wrong code, 503 when `SETUP_CODE` is missing or under 43 characters. |
| `POST /v1/pairings` | → `{"code":"XXXX-XXXX-XXXX-XXXX","expires_s":600}`: a public id (first group, 20 bits) and a secret (60 bits). |
| `POST /v1/pair` | `{"code","device_label"}` → `{"device_id","token"}`. 403 for a malformed, unknown, wrong, used, expired or voided code; 5 wrong secrets void that code. |
| `GET /v1/devices` | `[{"device_id","device_label","created_ms","revoked","head"}]` |
| `DELETE /v1/devices/{id}` | Revokes it. Its batches stay until a live Mac cleans them up. |
| `GET` / `PUT /v1/meta` | `X-DogEar-Version`; `PUT` needs `If-Match: <version>` (0 for the first write), 412 on a mismatch, 428 without it. Up to 1 MB. |
| `PUT /v1/log/{seq}` | Up to 8 MB, with `X-DogEar-SHA256: <hex sha256 of the body>` (400 without it; 400 `sha256_mismatch` when the bytes differ). `seq` must be head + 1, else 409 `{"head":n}`. The same digest again: 200; a different one: 409. An accepted batch is never replaced. |
| `GET /v1/heads` | `{"<device_id>":head,…}` |
| `GET /v1/log/{device}/{seq}` | The batch, with its `X-DogEar-SHA256`; 410 once deleted after a snapshot. |
| `PUT /v1/snapshot/{seq}` | Up to 95 MB (413 above), streamed; needs `Content-Length` (411). `X-DogEar-SHA256` is optional; when sent, R2 checks it. |
| `GET /v1/snapshot/{device}` | The latest snapshot, `X-DogEar-Through: <seq>`. |
| `DELETE /v1/log?through={seq}` | Deletes this Mac's batches up to `seq`, which a snapshot must cover (else 409). A run cut short (a 500) is finished by sending it again. |
| `PUT /v1/revoked/{device}/snapshot/{seq}`, `DELETE /v1/revoked/{device}/log?through={seq}` | The same, by a live Mac for a **revoked** one (403 while it is live). |
| `PUT /v1/audio/{sha256}` | The SHA-256 of the body must match (400). Up to 95 MB; needs `Content-Length`. |
| `GET` / `HEAD` / `DELETE /v1/audio/{sha256}` | |
| `GET /v1/audio?after={sha256}&limit=` | `[{"sha256","size","uploaded_ms"}]`, by `sha256`; `limit` 1–1000, default 100. |

R2 keys: `log/<device>/<seq, 12 digits>/<sha256>`, `snap/<device>/<seq>/<random>`, `audio/<sha256>`,
`meta/<random>`. D1 records which key is current; the snapshot and meta replaced last are kept until
the next replace, so a read that started before a replace still finds its bytes.

The Worker never hashes a body itself (the Free plan allows 10 ms of CPU per request): the digest a Mac
sends is handed to R2, which refuses bytes that do not match.

Snapshots and recordings are capped at 95 MB because Cloudflare limits a request body to 100 MB on the
Free and Pro plans; a Mac with more to send splits it.

## Develop

```sh
npm install
npm test             # vitest in workerd (Miniflare R2 + D1), then the config tests
npm run typecheck
npm run deploy:dry   # wrangler deploy --dry-run
npm run dev          # local D1 migrations, then wrangler dev
```
