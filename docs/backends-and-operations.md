# Backends and operations

Gatekeeper uses the same manager and policy model with every store. Choose the store from your process layout and durability needs, then add caching only when decision reads need it.

## Choose a backend

| Backend | Suitable for | Durability and deployment | Main limitation |
|---|---|---|---|
| `memstore` | Tests, examples and single-process services with disposable policy | Memory only; data disappears on restart | No persistence or cross-process sharing |
| `sqlitestore` | A single host or an embedded service | One SQLite file, with migrations applied at open | Not a network database for multiple hosts |
| `pgstore` | Multiple processes or hosts sharing policy | PostgreSQL, with transactional migrations under an advisory lock | Requires a PostgreSQL server and connection management |

All three stores are safe for concurrent use. SQLite and PostgreSQL drivers are pure Go; cgo is not required.

## In-memory store

Create it with `memstore.New()` and pass it to `gatekeeper.New`. It needs no close call and is the quickest way to learn or test policy behavior.

Because every manager with its own `memstore` has different data, use one shared store when multiple managers in the same process must see the same policy. Use SQLite or PostgreSQL when state must survive a restart.

## SQLite store

Call `sqlitestore.Open(path)` and defer `Close` during application shutdown. `sqlitestore.Memory` opens a private in-memory SQLite database, which is useful when tests should exercise SQL behavior without creating files.

Opening a store applies pending schema migrations. File databases use foreign keys, WAL journaling, a five-second busy timeout and immediate write transactions. In-memory SQLite is pinned to one connection so every operation sees the same database.

Use a filesystem path on durable local storage. A network filesystem must provide correct SQLite locking and WAL behavior; if it does not, use PostgreSQL instead. Back up with SQLite-aware backup tooling rather than copying only the main file while writes may be active.

An older binary refuses a database with a newer schema version. In particular, deploy binaries that understand explicit denies before any process creates deny assignments. Coordinate upgrades instead of running incompatible schema versions indefinitely.

## PostgreSQL store

Call `pgstore.Open(ctx, dsn)` with a pgx URL or key-value connection string. The returned store owns its connection pool and `Close` releases it.

If the application already configures a `*sql.DB`, pass it to `pgstore.New(ctx, db)`. In that form the application retains ownership of the pool, and closing the store does not close the pool. The database must use the pgx driver or another driver that exposes PostgreSQL errors as `*pgconn.PgError`.

`Open` and `New` apply pending migrations. Migrations run transactionally under an advisory lock, so processes starting together do not apply the same migration twice. Give the database role the privileges needed for the gatekeeper schema and migration operations. After migration, you can use a less privileged runtime role if your deployment separates those responsibilities.

PostgreSQL rejects NUL and invalid UTF-8 in strings. `pgstore` currently returns the raw driver error for those inputs rather than a gatekeeper validation sentinel.

## Add the read cache deliberately

`cachestore.New(inner, options...)` wraps any gatekeeper store and caches evaluator reads for items, hierarchy edges, assignments and delegations. Pass the cache to every manager in the process, not the raw inner store.

`cachestore.MaxStaleness(0)` is the default and the safest setting for revocation. Each decision probes the store revision once, so a write from another process is visible to the next decision. This replaces many decision reads with one revision query plus cached reads.

A nonzero `MaxStaleness(d)` reduces revision probes, but a revocation made by another process can remain invisible for up to `d`. Choose the value from your revocation requirement, not only from a throughput target. Writes through the same cache invalidate it immediately.

`MaxEntries` defaults to 100000. On overflow the cache drops its contents, which bounds memory but can cause a refill burst.

Approval requests, votes, audit entries and `List*` results are never cached. Errors are not cached, and returned records are copies. A failed revision probe fails the decision closed.

If you add your own store decorator, forward `Sync` by implementing `gatekeeper.Syncer`. A wrapper that hides `Sync` prevents cross-process cache invalidation.

## Deploy rule and policy changes

Rules are Go functions registered with each manager. Store data contains rule names, not their implementations. Use this deployment order when adding a rule:

1. Deploy code that registers the new rule to every process.
2. Create or update items and assignments that reference it.
3. Remove older rule versions only after no stored policy needs them.

A missing rule fails closed. A rule error in any applicable delegation branch fails the whole check closed, so monitor rule errors and test rules with malformed, missing and extreme parameters.

When changing an existing rule's behavior, remember that every request is evaluated live. There is no migration of past decisions. Export or separately retain application decision logs if you need historical evidence of the old behavior.

Approval policies and explicit denies also take effect live. An approver who loses the approver permission stops contributing to existing tallies. A requester or delegate affected by a new deny cannot use earlier grants.

## Manage time and revocation

The manager uses its clock for assignment windows, delegation windows, approval expiry and timestamps. Keep host clocks synchronized in a multi-process deployment. Use `WithClock` for deterministic tests, not as a production time source unless you control its behavior.

Window checks happen during each decision. No expiry worker is required for authorization. Administrative cleanup is still useful for removing unwanted records, but deleting expired records is not what makes them stop working.

Caching adds a separate cross-process revocation bound when `MaxStaleness` is nonzero. Measure the complete delay: source change, cache visibility and any application-side authorization caching you add.

## Operate audit history

Every successful policy or approval state change writes one audit entry in the same store transaction. Failed changes leave no entry. `PruneAudit` removes history without adding an entry or advancing the sequence. `LatestAuditSeq` is also the revision used by cache invalidation, so preserve store behavior rather than modifying audit tables directly.

Use `ListAudit` with `AfterSeq` for incremental export. The sequence always increases and is never reused, including after pruning. Filter exports by time or subject only when you also retain enough context to interpret item and domain changes.

Set a retention period from your compliance and storage requirements. Export before `PruneAudit` if long-term history is needed. The log is not hash-chained, so database administrators with write access can alter or remove history in backends that do not add their own restrictions.

## Back up and recover

Back up policy data and audit history together so restored grants can be interpreted alongside their administrative history. Use SQLite-aware or PostgreSQL-native backup tools and test restoration into a new store.

After restoration, confirm:

- the application binary supports the restored schema version;
- every process registers the stored rule names;
- subject and tenant IDs still match the identity system;
- clocks and time windows have the expected effect;
- approval requests restored in a pending state are still appropriate for the business workflow;
- application idempotency records are restored with approval state, preventing a repeated external side effect.

Gatekeeper cannot make a business transaction atomic with an unrelated database or external API. Design recovery around the approval ID and the business operation's idempotency key.

## Verify a deployment

Run the project's `make build` and `make test` for code changes. For a deployed application, also exercise the real backend and configuration:

1. Check allow, ordinary deny, explicit deny and expired-window cases.
2. Revoke a grant in one process and measure when another process denies it.
3. Stop rule registration in a test environment and confirm checks fail closed.
4. Verify two-party approval, changed-parameter rejection and single-use consumption.
5. Page through audit entries and confirm actor IDs are present.
6. Restart the service and confirm policy state and connection ownership behave as expected.
