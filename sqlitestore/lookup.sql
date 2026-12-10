-- Schema v2: reverse-lookup indexes. Covering (item, created_at, id) lets
-- AssignmentsByItem and DelegationsByItem return rows in order straight from
-- the index; the v1 single-column item indexes become redundant.
DROP INDEX assignments_item;
DROP INDEX delegations_item;
CREATE INDEX assignments_item_order ON assignments(item, created_at, id);
CREATE INDEX delegations_item_order ON delegations(item, created_at, id);
