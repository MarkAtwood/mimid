-- A provider's user records and their bearer tokens are no longer JMAP's
-- (decision mimid-1wgh.177: the agent reaches the server over the live
-- stream only): `jmap_account` becomes `account` and `jmap_token`
-- becomes `token`. The rows, columns and constraints are unchanged.
--
-- SQLite's RENAME (legacy_alter_table off, the default since 3.26)
-- rewrites the references to a renamed table in other tables, so
-- `token.account_id` and `blob.account_id` go on naming the account
-- table. The indexes of 0017 keep their table and are renamed by being
-- made again.
ALTER TABLE jmap_account RENAME TO account;
ALTER TABLE jmap_token RENAME TO token;

DROP INDEX jmap_token_id;
DROP INDEX jmap_token_account;
CREATE UNIQUE INDEX token_by_id ON token (token_id);
CREATE INDEX token_by_account ON token (account_id);
