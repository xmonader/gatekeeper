-- gatekeeper PostgreSQL schema, version 1.
--
-- Every TEXT column is COLLATE "C" so ORDER BY and index order match Go's
-- bytewise string comparison whatever the database's own collation is.
-- Timestamps are fixed-width RFC3339 nanosecond TEXT (see pgstore.timeLayout):
-- timestamptz would round to microseconds.

CREATE TABLE items (
	name        TEXT COLLATE "C" PRIMARY KEY,
	type        INTEGER NOT NULL,
	description TEXT COLLATE "C" NOT NULL DEFAULT '',
	rule        TEXT COLLATE "C" NOT NULL DEFAULT '',
	approval    TEXT COLLATE "C",
	created_at  TEXT COLLATE "C",
	updated_at  TEXT COLLATE "C"
);

CREATE TABLE item_children (
	parent TEXT COLLATE "C" NOT NULL REFERENCES items(name) ON DELETE CASCADE,
	child  TEXT COLLATE "C" NOT NULL REFERENCES items(name) ON DELETE CASCADE,
	PRIMARY KEY (parent, child)
);
CREATE INDEX item_children_child ON item_children(child);

CREATE TABLE assignments (
	id         TEXT COLLATE "C" PRIMARY KEY,
	subject    TEXT COLLATE "C" NOT NULL,
	item       TEXT COLLATE "C" NOT NULL REFERENCES items(name) ON DELETE CASCADE,
	domain     TEXT COLLATE "C" NOT NULL,
	not_before TEXT COLLATE "C",
	not_after  TEXT COLLATE "C",
	rule       TEXT COLLATE "C" NOT NULL DEFAULT '',
	delegable  BOOLEAN NOT NULL,
	deny       BOOLEAN NOT NULL DEFAULT FALSE,
	created_at TEXT COLLATE "C"
);
CREATE INDEX assignments_subject ON assignments(subject);
CREATE INDEX assignments_item_order ON assignments(item, created_at NULLS FIRST, id);

CREATE TABLE delegations (
	id          TEXT COLLATE "C" PRIMARY KEY,
	delegator   TEXT COLLATE "C" NOT NULL,
	delegate    TEXT COLLATE "C" NOT NULL,
	item        TEXT COLLATE "C" NOT NULL REFERENCES items(name) ON DELETE CASCADE,
	domain      TEXT COLLATE "C" NOT NULL,
	not_before  TEXT COLLATE "C",
	not_after   TEXT COLLATE "C",
	redelegable BOOLEAN NOT NULL,
	created_at  TEXT COLLATE "C"
);
CREATE INDEX delegations_delegate ON delegations(delegate);
CREATE INDEX delegations_delegator ON delegations(delegator);
CREATE INDEX delegations_item_order ON delegations(item, created_at NULLS FIRST, id);

CREATE TABLE approval_requests (
	id            TEXT COLLATE "C" PRIMARY KEY,
	requester     TEXT COLLATE "C" NOT NULL,
	permission    TEXT COLLATE "C" NOT NULL REFERENCES items(name) ON DELETE CASCADE,
	domain        TEXT COLLATE "C" NOT NULL,
	params_digest TEXT COLLATE "C" NOT NULL,
	status        INTEGER NOT NULL,
	created_at    TEXT COLLATE "C",
	expires_at    TEXT COLLATE "C",
	closed_at     TEXT COLLATE "C"
);
CREATE INDEX approval_requests_permission ON approval_requests(permission);

CREATE TABLE approval_votes (
	request_id TEXT COLLATE "C" NOT NULL REFERENCES approval_requests(id) ON DELETE CASCADE,
	approver   TEXT COLLATE "C" NOT NULL,
	approve    BOOLEAN NOT NULL,
	comment    TEXT COLLATE "C" NOT NULL DEFAULT '',
	at         TEXT COLLATE "C",
	PRIMARY KEY (request_id, approver)
);

-- The revision counter. Audit sequence numbers come from this single row
-- (UPDATE ... RETURNING inside each mutation transaction) instead of a
-- SEQUENCE: the row lock is held until commit, so writers are ordered and
-- Seq order equals commit order. A sequence hands out numbers at insert
-- time, letting a reader see seq 10 committed while seq 9 is still in
-- flight, which breaks AfterSeq paging and cache revision checks. The
-- counter never moves back, so it survives PruneAudit.
CREATE TABLE gk_revision (
	id SMALLINT PRIMARY KEY CHECK (id = 1),
	n  BIGINT NOT NULL
);
INSERT INTO gk_revision (id, n) VALUES (1, 0);

-- Audit log. There is deliberately no foreign key to items: deleting an
-- item must not delete its history.
CREATE TABLE audit_log (
	seq     BIGINT PRIMARY KEY,
	at      TEXT COLLATE "C" NOT NULL,
	actor   TEXT COLLATE "C" NOT NULL,
	action  TEXT COLLATE "C" NOT NULL,
	subject TEXT COLLATE "C" NOT NULL,
	item    TEXT COLLATE "C" NOT NULL,
	domain  TEXT COLLATE "C" NOT NULL,
	detail  TEXT COLLATE "C" NOT NULL
);
CREATE INDEX audit_log_at ON audit_log(at);
CREATE INDEX audit_log_subject ON audit_log(subject, seq);
CREATE INDEX audit_log_item ON audit_log(item, seq);

-- Entries are append-only; only PruneAudit may remove them.
CREATE FUNCTION audit_log_reject_update() RETURNS trigger AS $$
BEGIN
	RAISE EXCEPTION 'audit_log is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
	FOR EACH ROW EXECUTE FUNCTION audit_log_reject_update();
