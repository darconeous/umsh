-- v37: Automatic PFS. With it on, every direct message to the peer goes
-- under a session with perfect forward secrecy.

ALTER TABLE node ADD COLUMN auto_pfs INTEGER NOT NULL DEFAULT 0;
