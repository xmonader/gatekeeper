## Current State
- Done: core model (items DAG, domains, timed assignments, rules), live delegation, multi-party approval, memstore, sqlitestore, conformance suite (storetest), examples, README.
- Next: act on independent review findings; WSO2 outbound provisioning (SCIM2) design.
- Blocked: nothing.

## Key Decisions
- Gatekeeper is the source of truth; WSO2 is a sync target (push preferred, import optional). (2026-12-10)
- Delegation evaluated live with intersection semantics: delegator must hold the *requested* permission delegably at check time. (2026-12-10)
- Approval votes count once per root grantor; requester-rooted grants never count. Approvals bound by canonical JSON SHA-256 of params; single-use via atomic status transition. (2026-12-10)
- SQLite driver: modernc.org/sqlite v1.59.0 (newest supporting Go 1.25). (2026-12-10)
- Global domain "" grants apply in every domain. (2026-12-10)

## Architecture Notes
- Root package: Manager (validation + evaluation), Store interface. Stores enforce integrity only (existence, uniqueness, acyclicity, cascades).
- Check path: BFS ancestors of target per holder (item rules prune), then assignments, then delegations (recursive, visiting-set cycle guard, depth limit).
- storetest.Run runs store contract + all Manager scenarios against any backend.
