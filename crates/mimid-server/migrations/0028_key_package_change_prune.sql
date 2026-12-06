-- Bound the KeyPackage change log (bead mimid-1wgh.177.1.44).
--
-- The log (0013_findings.sql) grew by a row for every KeyPackage stored or
-- removed and by two for every last-resort one handed out, and nothing
-- deleted any. Its one reader now is the KeyPackage state, the highest
-- number among a user's rows (binary-live-stream.md §7, §9.2): the state
-- is opaque, compared only for equality, and no request resumes from it,
-- so the rows below a user's highest are read by nothing. Each new row
-- deletes them, which keeps one row per user that ever had a KeyPackage.
--
-- AUTOINCREMENT keeps numbers from being reused after the deletion, so a
-- user's state still only moves forward.

CREATE TRIGGER key_package_change_pruned AFTER INSERT ON key_package_change
BEGIN
    DELETE FROM key_package_change
    WHERE user_uri = NEW.user_uri AND modseq < NEW.modseq;
END;

DELETE FROM key_package_change
WHERE modseq < (
    SELECT max(newer.modseq) FROM key_package_change AS newer
    WHERE newer.user_uri = key_package_change.user_uri
);
