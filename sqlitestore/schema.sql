CREATE TABLE items (
	name        TEXT PRIMARY KEY,
	type        INTEGER NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	rule        TEXT NOT NULL DEFAULT '',
	approval    TEXT,
	created_at  INTEGER,
	updated_at  INTEGER
);

CREATE TABLE item_children (
	parent TEXT NOT NULL REFERENCES items(name) ON DELETE CASCADE,
	child  TEXT NOT NULL REFERENCES items(name) ON DELETE CASCADE,
	PRIMARY KEY (parent, child)
);
CREATE INDEX item_children_child ON item_children(child);

CREATE TABLE assignments (
	id         TEXT PRIMARY KEY,
	subject    TEXT NOT NULL,
	item       TEXT NOT NULL REFERENCES items(name) ON DELETE CASCADE,
	domain     TEXT NOT NULL,
	not_before INTEGER,
	not_after  INTEGER,
	rule       TEXT NOT NULL DEFAULT '',
	delegable  INTEGER NOT NULL,
	created_at INTEGER
);
CREATE INDEX assignments_subject ON assignments(subject);
CREATE INDEX assignments_item ON assignments(item);

CREATE TABLE delegations (
	id          TEXT PRIMARY KEY,
	delegator   TEXT NOT NULL,
	delegate    TEXT NOT NULL,
	item        TEXT NOT NULL REFERENCES items(name) ON DELETE CASCADE,
	domain      TEXT NOT NULL,
	not_before  INTEGER,
	not_after   INTEGER,
	redelegable INTEGER NOT NULL,
	created_at  INTEGER
);
CREATE INDEX delegations_delegate ON delegations(delegate);
CREATE INDEX delegations_delegator ON delegations(delegator);
CREATE INDEX delegations_item ON delegations(item);

CREATE TABLE approval_requests (
	id            TEXT PRIMARY KEY,
	requester     TEXT NOT NULL,
	permission    TEXT NOT NULL,
	domain        TEXT NOT NULL,
	params_digest TEXT NOT NULL,
	status        INTEGER NOT NULL,
	created_at    INTEGER,
	expires_at    INTEGER,
	closed_at     INTEGER
);

CREATE TABLE approval_votes (
	request_id TEXT NOT NULL REFERENCES approval_requests(id) ON DELETE CASCADE,
	approver   TEXT NOT NULL,
	approve    INTEGER NOT NULL,
	comment    TEXT NOT NULL DEFAULT '',
	at         INTEGER,
	PRIMARY KEY (request_id, approver)
);
