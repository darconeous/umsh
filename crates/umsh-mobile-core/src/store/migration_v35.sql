-- v35: the tables, columns, and indexes of groups take their names. Only
-- schema names change; no row is written. The group table is `mesh_group`
-- because GROUP is a reserved word.
--
-- Renaming a table rewrites the REFERENCES clauses that name it and its
-- `sqlite_sequence` row, so cascades and row ID sequences carry over.
-- Some SQLite builds, Apple's among them, default `legacy_alter_table` to
-- on, which leaves REFERENCES clauses behind unless foreign keys are being
-- enforced; it is turned off so the result does not depend on that.

PRAGMA legacy_alter_table = OFF;

ALTER TABLE channel RENAME TO mesh_group;
ALTER TABLE mesh_group RENAME COLUMN channel_id_hex TO group_hint_hex;
ALTER TABLE channel_conversation RENAME TO group_conversation;
ALTER TABLE group_conversation RENAME COLUMN channel_id TO group_record_id;

DROP INDEX channel_owner_idx;
CREATE INDEX mesh_group_owner_idx ON mesh_group (owner_identity_id, id);
DROP INDEX channel_conversation_address_idx;
CREATE INDEX group_conversation_address_idx
    ON group_conversation (owner_identity_id, conversation_address);
