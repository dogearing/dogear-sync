-- dogear-sync, protocol v1. The server stores opaque bytes (in R2) and this
-- bookkeeping (in D1). Nothing here is content: labels are ciphertext the
-- Macs made, tokens are kept only as SHA-256 hashes.

-- Every Mac that ever claimed or paired. A revoked row stays (its batches
-- may still be cleaned up by a live Mac); "claimed" means this table is not
-- empty.
CREATE TABLE devices (
  device_id    TEXT PRIMARY KEY,           -- 32 lowercase hex
  device_label TEXT NOT NULL,              -- base64 of the Mac's encrypted label, stored as given
  token_hash   TEXT NOT NULL UNIQUE,       -- hex SHA-256 of the bearer token
  created_ms   INTEGER NOT NULL,
  revoked_ms   INTEGER                     -- NULL while the token works
);

-- One row per device: how far its log has got, what has been deleted, and
-- its latest snapshot.
CREATE TABLE heads (
  device_id        TEXT PRIMARY KEY REFERENCES devices(device_id),
  head             INTEGER NOT NULL DEFAULT 0,  -- last accepted seq; 0 = none
  log_floor        INTEGER NOT NULL DEFAULT 0,  -- batches 1..log_floor are deleted (410)
  snapshot_through INTEGER,                     -- NULL = no snapshot
  snapshot_size    INTEGER
);

-- Pairing codes: single use, ten minutes, void after five wrong tries.
-- Only the hash of the (normalised) code is kept.
CREATE TABLE pairings (
  code_hash  TEXT PRIMARY KEY,
  created_by TEXT NOT NULL REFERENCES devices(device_id),
  created_ms INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL,
  failures   INTEGER NOT NULL DEFAULT 0,
  used_ms    INTEGER
);

-- The one shared meta document. Its bytes are in R2 under r2_key; a new
-- version gets a new key, so a lost If-Match race never overwrites the
-- winner's bytes.
CREATE TABLE meta (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  version    INTEGER NOT NULL,
  r2_key     TEXT NOT NULL,
  size       INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL
);

-- Encrypted recordings, addressed by the SHA-256 of their ciphertext.
CREATE TABLE audio (
  sha256      TEXT PRIMARY KEY,            -- 64 lowercase hex
  size        INTEGER NOT NULL,
  uploaded_ms INTEGER NOT NULL
);
