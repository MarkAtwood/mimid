-- Per-account keyMaterial consent policy (decision mimid-1wgh.369;
-- bead mimid-ln78.1). INVENTED, NOT FROM SPEC.
--
-- 'explicit' is the default: a target's KeyPackages are handed out
-- only after the target has granted consent. An account may opt into
-- 'implicit', the behaviour every account had before this column
-- existed. Existing rows therefore become 'explicit'; the default is
-- only for rows created from now on. The CHECK keeps a typo or a
-- damaged value out; a value that somehow gets past it is read as
-- StoreError::Corrupt, never as an implicit allow.
ALTER TABLE account ADD COLUMN consent_mode TEXT NOT NULL DEFAULT 'explicit'
    CHECK (consent_mode IN ('explicit', 'implicit'));
