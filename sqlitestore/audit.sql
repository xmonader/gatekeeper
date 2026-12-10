-- Audit log. AUTOINCREMENT keeps seq increasing even after rows are pruned.
-- There is deliberately no foreign key to items: deleting an item must not
-- delete its history.
CREATE TABLE audit_log (
	seq     INTEGER PRIMARY KEY AUTOINCREMENT,
	at      TEXT NOT NULL,
	actor   TEXT NOT NULL,
	action  TEXT NOT NULL,
	subject TEXT NOT NULL,
	item    TEXT NOT NULL,
	domain  TEXT NOT NULL,
	detail  TEXT NOT NULL
);
CREATE INDEX audit_log_at ON audit_log(at);
CREATE INDEX audit_log_subject ON audit_log(subject, seq);
CREATE INDEX audit_log_item ON audit_log(item, seq);

-- Entries are append-only; only PruneAudit may remove them.
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
	SELECT RAISE(ABORT, 'audit_log is append-only');
END;
