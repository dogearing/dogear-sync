-- Pairing codes become two parts: a public id (looked up) and a secret
-- (compared). Wrong secrets count against that one code only, so nobody can
-- void other people's codes by guessing. Codes live ten minutes, so the old
-- table is dropped rather than carried over.
DROP TABLE pairings;

CREATE TABLE pairings (
  pairing_id  TEXT PRIMARY KEY,            -- 4 Crockford base32 characters (20 bits), unique among live codes
  secret_hash TEXT NOT NULL,               -- hex SHA-256 of the 12-character secret (60 bits)
  created_by  TEXT NOT NULL REFERENCES devices(device_id),
  created_ms  INTEGER NOT NULL,
  expires_ms  INTEGER NOT NULL,
  failures    INTEGER NOT NULL DEFAULT 0,  -- wrong secrets for this id; 5 voids it
  used_ms     INTEGER
);
