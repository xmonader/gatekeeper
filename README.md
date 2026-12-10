# gatekeeper

Role-based access control for Go. It covers classic hierarchical RBAC (roles, permissions, business rules, the Yii model) and adds:

- **Domains (tenants):** a grant belongs to a domain. Admin of `acme` is not admin of `globex`. Grants in the global domain (`""`) apply everywhere.
- **Timed access:** every assignment and delegation can have a `[NotBefore, NotAfter)` window. Expiry is evaluated at check time, so no cleanup job is needed.
- **Live delegation:** pass a role or permission you hold to someone else, such as a consultant. The delegate's access is the live intersection of what you delegated and what you still hold. When you lose access, everyone below you loses it at the same instant. Re-delegation is opt-in, and a depth limit bounds chain length.
- **Multi-party approval:** mark a permission as needing N approvers. Approvals are bound to one exact action (by a parameter digest), single-use, time-limited, re-validated when used, and counted once per root grantor, so a boss and their delegate count as one vote.
- **Explainable decisions:** every allow comes with the grant chain that produced it: assignment, item path, and delegation hops.

## Install

```
go get github.com/xmonader/gatekeeper
```

Requires Go 1.25+. The SQLite backend is pure Go (no cgo).

## Quick start

```go
store, err := sqlitestore.Open("gatekeeper.db") // or sqlitestore.Memory, or memstore.New()
if err != nil { ... }
defer store.Close()
m := gatekeeper.New(store)

m.CreateItem(ctx, gatekeeper.Item{Name: "editor", Type: gatekeeper.RoleType})
m.CreateItem(ctx, gatekeeper.Item{Name: "posts:update", Type: gatekeeper.PermissionType})
m.AddChild(ctx, "editor", "posts:update")

m.Assign(ctx, gatekeeper.Assignment{
    Subject: "alice", Item: "editor", Domain: "acme",
    Delegable: true,
    Window:    gatekeeper.Window{NotAfter: time.Now().Add(30 * 24 * time.Hour)},
})

d, err := m.Check(ctx, gatekeeper.Request{Subject: "alice", Item: "posts:update", Domain: "acme"})
if err != nil { ... }      // errors always come with a Deny decision
if d.Allowed() { ... }
```

`example_test.go` has complete, runnable delegation and approval walkthroughs.

## Decisions

`Check` returns a `Decision` with one of three effects:

| Effect | Meaning |
|---|---|
| `Allow` | Go ahead. `Decision.Grant` explains why. |
| `Deny` | No grant. Also returned alongside any error. |
| `NeedsApproval` | The subject holds the permission, but it has an approval policy. Use `RequestApproval`. |

An unknown item name returns `ErrNotFound`, so a typo surfaces as an error instead of a silent permanent deny.

## Rules

```go
m.RegisterRule("is-author", func(ctx context.Context, rc gatekeeper.RuleContext) (bool, error) {
    return rc.Params["author"] == rc.Actor, nil
})
m.CreateItem(ctx, gatekeeper.Item{Name: "posts:update-own", Type: gatekeeper.PermissionType, Rule: "is-author"})
```

A rule on an item is checked whenever a check passes through that item. A rule on an assignment is checked when that assignment is used. Rules are code, so every process sharing a store must register the same rules. A rule that errors, panics, or isn't registered fails the check closed. `rc.Actor` is the requesting subject; `rc.Holder` is whose grant is being evaluated (they differ inside delegation chains).

## Delegation

```go
m.Delegate(ctx, gatekeeper.Delegation{
    Delegator: "alice", Delegate: "consultant",
    Item: "posts:read", Domain: "acme",
    Window: gatekeeper.Window{NotAfter: time.Now().Add(7 * 24 * time.Hour)},
    Redelegable: false,
})
```

- The delegator must hold the item now through a `Delegable` assignment, or a `Redelegable` delegation within the depth limit. The company decides whether you may pass a grant on.
- On every check the delegator must still hold the requested permission, delegably, in the request's domain. The effective time window is the overlap of every window in the chain.
- `WithMaxDelegationDepth(n)` (default 3) bounds hops. A value of 0 disables delegation.
- Delegation rows survive when the delegator loses access. If the delegator regains a delegable grant while the delegation's window is still open, the delegation works again. Call `RevokeDelegation` when that isn't wanted.

## Multi-party approval

```go
m.CreateItem(ctx, gatekeeper.Item{
    Name: "wire:send", Type: gatekeeper.PermissionType,
    Approval: &gatekeeper.ApprovalPolicy{
        Required: 2, ApproverPermission: "wire:approve", TTL: time.Hour,
        AllowDelegatedApprovers: false, Veto: true,
    },
})

r, _ := m.RequestApproval(ctx, req)              // requester must hold wire:send
m.Vote(ctx, r.ID, "cfo", true, "invoice matches")
m.Vote(ctx, r.ID, "ceo", true, "")
d, err := m.ConsumeApproval(ctx, r.ID, req)      // Allow once; replay fails
```

Guarantees:

- **Bound to the action:** `req` must match the request's subject, permission, domain and parameter digest. A request approved for a $50k transfer cannot be reused for a different one.
- **Single use:** consuming is an atomic state transition, so concurrent consumers cannot both succeed.
- **Live re-validation:** when the request is consumed, the requester must still hold the permission, and each approver must still be eligible. Votes from approvers who lost the right stop counting.
- **No self-approval:** the requester's vote never counts, and neither does a vote from someone whose approver right was delegated by the requester.
- **One vote per root grantor:** votes from a delegator and their delegates count once.
- `GetApproval` returns the votes and the current valid tally for UIs.

Constraints:

- Params of an approval-protected request must be plain values: nil, bools, numbers, valid UTF-8 strings, and slices, arrays and string-keyed maps of those. Structs, pointers, custom marshalers and invalid UTF-8 are rejected with `ErrInvalid`, because each can make two different actions produce the same digest. Byte slices, `json.Number`, float32 and cyclic or over-deep (32+ levels) values are rejected for the same reason. Convert, for example, `time.Time` to a string and `[]byte` to a string first.
- An approval-protected permission must be a leaf in the hierarchy. Otherwise holding it would grant its children without approval.
- Deleting a permission deletes its approval requests and votes.
- Rules on the approver permission are evaluated without request parameters, because the request stores only the digest.

## Lookups

Reverse queries for admin screens and filtered lists. Every result is confirmed by the same evaluation `Check` runs, so a lookup never lists an allowed subject or item that `Check` would deny.

```go
who, _ := m.Subjects(ctx, "posts:update", "acme", gatekeeper.LookupOptions{})   // []SubjectAccess, by subject
what, _ := m.Permissions(ctx, "alice", "acme", gatekeeper.LookupOptions{})      // []ItemAccess, roles and permissions, by name
ok, _ := m.Filter(ctx, gatekeeper.Request{Subject: "alice", Item: "posts:update", Domain: "acme"}, posts) // []bool per candidate Params
```

- Each entry carries the `Effect` (`Allow` or `NeedsApproval`) and the `Grant` that explains it, including delegation chains.
- Rules need `Params`. A path guarded by a rule that fails for the given `Params` is excluded. Set `LookupOptions.IncludeConditional` to list it anyway with `Conditional: true`: the holder has the item "if the rules pass", which suits "edit own posts" in a UI. Conditional entries are the ones `Check` denies for those `Params` but would allow with every rule passing.
- `Filter` returns true only for `Allow`. `Request.Params` must be nil because each candidate supplies its own. Hierarchy, assignment and delegation reads are shared across candidates, rules run per candidate.
- Candidates come from indexed store lookups (`Store.AssignmentsByItem`, `Store.DelegationsByItem`). Cost is one `Check`-equivalent evaluation per candidate; `Permissions` is O(descendants x ancestors) on a dense hierarchy. Pass a context with a deadline to bound it. A rule error fails the whole query.
- Results are not a transaction snapshot: concurrent writes may or may not show up.

## Backends

| Package | Use |
|---|---|
| `memstore` | In-memory reference store. Tests, single-process services. |
| `sqlitestore` | SQLite via `modernc.org/sqlite`. `Open(path)` or `Open(sqlitestore.Memory)`. Foreign keys, WAL, busy timeout, immediate write transactions, embedded migrations. |

A new backend implements `gatekeeper.Store` and must pass the conformance suite:

```go
func TestConformance(t *testing.T) {
    storetest.Run(t, func(t *testing.T) gatekeeper.Store { return mystore.New(...) })
}
```

The suite covers both the storage contract and every Manager scenario: hierarchy, domains, time, rules, delegation and approvals.

## Development

```
make build   # go build + go vet
make test    # go test -race
make lint    # go vet + staticcheck
```

## Roadmap

- WSO2 Identity Server: push users and role assignments out of gatekeeper (gatekeeper stays the source of truth), and optionally import from WSO2. All `List*` store methods exist for full reconciliation.
- Decision caching, HTTP middleware, deny rules, broader separation-of-duty constraints.
