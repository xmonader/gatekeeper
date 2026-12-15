## Current State
- Done: core model (items DAG, domains, timed assignments, rules), live delegation, multi-party approval, memstore, sqlitestore, conformance suite (storetest), examples, README.
- Done: fixed all reproduced review findings (sqlite time overflow, digest collisions, approver chains through requester, protected-permission leaves, delegation memoization, veto race, stale approvals).
- Done (2026-12-10): audit log, explicit deny, reverse lookups (Subjects/Permissions/Filter), cachestore with cross-process invalidation, pgstore (Postgres). Built by parallel agents, merged, independently reviewed (no critical/high; two fail-closed deny findings fixed in 29fee71).
- Done (2026-12-11): documentation home, two verified tutorials with runnable programs, application integration guide, backend and operations guide. Independent learner and code reviews passed.
- Next: WSO2 outbound provisioning (SCIM2) design. Optional: trim sqlite lookup differential test (~40s under -race).
- Blocked: nothing.

## Key Decisions
- Gatekeeper is the source of truth; WSO2 is a sync target (push preferred, import optional). (2026-12-10)
- Delegation evaluated live with intersection semantics: delegator must hold the *requested* permission delegably at check time. (2026-12-10)
- Approval votes count once per root grantor; requester-rooted grants never count. Approvals bound by canonical JSON SHA-256 of params; single-use via atomic status transition. (2026-12-10)
- SQLite driver: modernc.org/sqlite v1.59.0 (newest supporting Go 1.25). (2026-12-10)
- Global domain "" grants apply in every domain. (2026-12-10)
- SQLite times stored as fixed-width RFC3339 nanosecond TEXT (years 1-9999); int64 nanos overflowed after 2262. (2026-12-10)
- SQLite schema v1 is frozen as of 76e02a2; any further change needs a new migration entry. (2026-12-10)
- SQLite migrations: v1 schema, v2 audit, v3 deny, v4 lookup indexes. pgstore has its own single v1 schema. (2026-12-10)
- Audit Seq doubles as the cache revision; it must follow commit order (pgstore uses a single-row counter, not a SEQUENCE). (2026-12-10)
- Deny beats allow, covers all descendants ignoring item rules, applies to every holder in a delegation chain; deny rule errors fail closed; structural evaluation (Delegate, conditional lookups) skips rule-carrying denies. (2026-12-10)
- Lookups confirm every candidate through decide, so they can never disagree with Check. (2026-12-10)
- Stores enforce ValidateEdge/ValidateItemUpdate inside the write transaction, so a protected permission can never gain children. pgstore locks parent and child rows and sets read committed. (2026-12-15)
- Known, accepted: a rule error in any delegation branch fails the whole check closed. (2026-12-10)

## Architecture Notes
- Root package: Manager (validation + evaluation), Store interface. Stores enforce integrity (existence, uniqueness, acyclicity, cascades) and the hierarchy rules in hierarchy.go.
- Check path: BFS ancestors of target per holder (item rules prune), then assignments, then delegations (recursive, visiting-set cycle guard, depth limit).
- storetest.Run runs store contract + all Manager scenarios against any backend.
- cachestore: Manager calls Syncer.Sync once per decision/lookup entry point; MaxStaleness bounds cross-process revocation delay (0 = next decision).
- pgstore tests start a throwaway socket-only Postgres 18 cluster unless GATEKEEPER_PG_DSN is set.
- Known limits: pgstore rejects NUL/invalid UTF-8 strings with a raw driver error; audit is not hash-chained; no per-object relationship tuples (ReBAC).
