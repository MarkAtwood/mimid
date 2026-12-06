-- Blob octets move out of the database into files under the blobs
-- directory beside it, one per blob, named by its id (bead
-- mimid-1wgh.14.8). The table keeps what reading a blob by account and
-- the per-account quota need.
--
-- The blobs stored before this migration are discarded, octets and rows
-- both: no instance serves users yet, so none is copied out (Mark,
-- 2026-12-06). A message that names one gets 404 from /assets.
DROP TABLE blob;

CREATE TABLE blob (
    -- 16 random octets, unpadded base64url: 22 characters. Also the name
    -- of the blob's file.
    blob_id TEXT PRIMARY KEY CHECK (length(blob_id) = 22),
    -- The uploader. Only this account may read the blob by account.
    account_id TEXT NOT NULL REFERENCES account (account_id),
    -- The Content-Type of the upload request (RFC 8620 §6.1 `type`).
    media_type TEXT NOT NULL,
    -- The file's length in octets, for the quota.
    size INTEGER NOT NULL CHECK (size >= 0),
    -- Upload time, milliseconds since the UNIX epoch. The file's mtime
    -- is set to it, and expiry goes by the mtime, not by this column.
    created_at INTEGER NOT NULL CHECK (created_at >= 0)
) STRICT;

CREATE INDEX blob_by_account ON blob (account_id);
