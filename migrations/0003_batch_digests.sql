-- Accepted batches are recorded here, digest included, in the same
-- transaction that moves the head. Their bytes are in R2 under a key that
-- names the digest (log/<device>/<seq, 12 digits>/<sha256>), so a second
-- writer of the same seq can never overwrite an accepted batch, and a re-put
-- is compared against this digest.
CREATE TABLE batches (
  device_id TEXT NOT NULL REFERENCES devices(device_id),
  seq       INTEGER NOT NULL,
  sha256    TEXT NOT NULL,              -- 64 lowercase hex, as sent in X-DogEar-SHA256 and checked by R2
  size      INTEGER NOT NULL,
  PRIMARY KEY (device_id, seq)
);

-- Snapshots get a fresh key per upload (snap/<device>/<seq>/<random>); the
-- one replaced is kept as the previous until the next replace, so a GET that
-- read the old row still finds its bytes.
ALTER TABLE heads ADD COLUMN snapshot_key TEXT;
ALTER TABLE heads ADD COLUMN snapshot_prev_key TEXT;

-- The same for meta.
ALTER TABLE meta ADD COLUMN prev_r2_key TEXT;
