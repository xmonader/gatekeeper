# Tutorial: delegate temporary access and require approval

Some access should be narrow and temporary. A consultant may need to read posts for a week without receiving the editor's update permission. A wire transfer may need two approvers, and their approval must apply to one amount and destination only.

This tutorial builds both flows. The complete program is [`docs/code/delegation-approval/main.go`](../code/delegation-approval/main.go).

**Before you start:** complete the [publishing tutorial](rbac.md) or make sure you understand items, assignments, domains and `Check`. The program uses a fixed manager clock so its time windows are deterministic.

## Delegate one permission

Alice holds `editor` through a delegable assignment. She delegates only `posts:read` to a consultant:

```go
assignment, err := m.Assign(ctx, gk.Assignment{
	Subject: "alice", Item: "editor", Domain: "acme", Delegable: true,
	Window: gk.Window{NotAfter: now.Add(30 * 24 * time.Hour)},
})
must(err)
_, err = m.Delegate(ctx, gk.Delegation{
	Delegator: "alice", Delegate: "consultant", Item: "posts:read", Domain: "acme",
	Window: gk.Window{NotAfter: now.Add(7 * 24 * time.Hour)},
})
must(err)
```

`Delegable: true` permits Alice to pass on access. It does not delegate anything by itself. The `Delegate` call chooses one item and one recipient. `Redelegable` is left false, so the consultant cannot pass the permission to someone else.

Both windows use the half-open interval `[NotBefore, NotAfter)`. The
consultant's access ends at the earlier of the delegation expiry and the end
of Alice's assignment. With the fixed clock starting on January 15, the seven
day delegation ends before the 30 day source assignment. At exactly
`NotAfter`, the window is closed. The default maximum delegation depth is
three hops; `WithMaxDelegationDepth(0)` disables delegation.

The program checks two permissions, revokes Alice's assignment, and checks read access again:

```go
check(ctx, m, gk.Request{Subject: "consultant", Item: "posts:read", Domain: "acme"})
check(ctx, m, gk.Request{Subject: "consultant", Item: "posts:update", Domain: "acme"})
must(m.Revoke(ctx, assignment.ID))
check(ctx, m, gk.Request{Subject: "consultant", Item: "posts:read", Domain: "acme"})
```

Run the complete program from the root of a gatekeeper source checkout:

```console
$ go run ./docs/code/delegation-approval
consultant posts:read: allow (root grant held by alice)
consultant posts:update: deny
consultant posts:read: deny
wire check: needs-approval
one vote: gatekeeper: not enough valid approvals
changed amount: gatekeeper: request does not match approval
two votes: allow
replay: gatekeeper: approval request is not pending
```

The first line is allowed because the delegated permission is below Alice's `editor` role. `Grant.Root().Holder` identifies Alice as the source of the access. The second line is denied because the delegation names only `posts:read`, not its sibling `posts:update`.

The third line shows live revocation. Gatekeeper keeps the delegation row when Alice's assignment is revoked, but re-evaluates her grant on every check. With no delegable source grant, the consultant has no access. If Alice receives a new delegable grant while the delegation window is still open, that row becomes effective again. Call `RevokeDelegation` when the delegation itself must end permanently.

## Protect a permission with an approval policy

An approval policy attaches to a permission. This policy requires two eligible approvers and gives a request one hour to collect votes:

```go
createItems(ctx, m, []gk.Item{
	{Name: "wire:approve", Type: gk.PermissionType},
	{Name: "wire:send", Type: gk.PermissionType, Approval: &gk.ApprovalPolicy{
		Required: 2, ApproverPermission: "wire:approve", TTL: time.Hour,
	}},
})
for _, assignment := range []gk.Assignment{
	{Subject: "alice", Item: "wire:send", Domain: "acme"},
	{Subject: "cfo", Item: "wire:approve", Domain: "acme"},
	{Subject: "ceo", Item: "wire:approve", Domain: "acme"},
} {
	_, err := m.Assign(ctx, assignment)
	must(err)
}
```

Alice can initiate a wire, while the CFO and CEO can approve one. These are
separate permissions so an approver does not need sending access and a sender
does not need approval access.

`Required: 2` counts valid approvers, not vote rows. `ApproverPermission`
identifies the permission an eligible voter must hold in the request's domain.
The one-hour `TTL` starts when `RequestApproval` creates the request. An
expired request cannot collect more votes or be consumed.

The assignments place all three rights in Acme. A vote by the CFO in a request
for Globex would not be eligible because the CFO's approver assignment does
not cover that domain.

An approval-protected permission must be a leaf in the item hierarchy. This
prevents an approved parent permission from granting unapproved children.
Both permissions created here are leaves because the program adds no children
to either one. Votes from Alice, the requester, never count even if she also
receives `wire:approve` later.

Delegated approvers are ineligible by default, so this policy rejects their votes with `ErrNotApprover`. Set `AllowDelegatedApprovers: true` when your policy permits them. Even then, votes derived from the same root grantor count once, which prevents one person's delegation chain from satisfying a two-party policy.

## Bind approval to the exact request

The request parameters describe the business action:

```go
req := gk.Request{
	Subject: "alice", Item: "wire:send", Domain: "acme",
	Params: map[string]any{"to": "acct-9", "amount": 50000},
}
decision, err := m.Check(ctx, req)
must(err)
fmt.Println("wire check:", decision.Effect)
```

The output is `wire check: needs-approval`. Alice holds `wire:send`, so this is not a deny. It is not permission to send the wire either. The application must open an approval request, collect the required votes and consume the approval before performing the transfer:

```text
Check
  |
  +--> deny             stop
  |
  +--> allow            perform the action once
  |
  +--> needs-approval
           |
           v
    RequestApproval --> Vote --> ConsumeApproval --> perform the action once
```

Open the request and record the first vote:

```go
approval, err := m.RequestApproval(ctx, req)
must(err)
_, err = m.Vote(ctx, approval.ID, "cfo", true, "invoice matches")
must(err)
_, err = m.ConsumeApproval(ctx, approval.ID, req)
expectError("one vote", err, gk.ErrInsufficientApprovals)
```

Gatekeeper hashes the canonical request parameters and stores that digest
with the approval. “Canonical” means map keys are sorted before hashing, so
two maps with the same keys and values produce the same digest even when Go
iterates over them in a different order. Nil and empty parameter maps also
have the same digest.

`RequestApproval` succeeds because Alice structurally holds `wire:send` and
the permission has a policy. `Vote` checks the CFO's approver permission at
vote time. `ConsumeApproval` checks it again, along with Alice's sending
access, before counting the vote. The first consume attempt returns
`ErrInsufficientApprovals` because the policy needs two valid approvals and
only one is present. That failed attempt does not close the request.

After the CEO votes, the program tries to change the amount from 50000 to 50001:

```go
_, err = m.Vote(ctx, approval.ID, "ceo", true, "")
must(err)
changed := gk.Request{
	Subject: req.Subject, Item: req.Item, Domain: req.Domain,
	Params: map[string]any{"to": "acct-9", "amount": 50001},
}
_, err = m.ConsumeApproval(ctx, approval.ID, changed)
expectError("changed amount", err, gk.ErrApprovalMismatch)
```

The changed amount produces a different parameter digest, so consumption
fails with `ErrApprovalMismatch`. The destination is unchanged and only
`amount` moves from 50000 to 50001, but either difference is enough to reject
the request. Subject, permission and domain must match too.

The mismatch does not consume or reject the original approval. Passing the
original `req` then returns `allow` and atomically marks the request consumed.
At that point the tally has two valid root grantors, the CFO and CEO. A second
consume attempt returns `ErrApprovalClosed`; another caller cannot replay it,
even when it supplies the identical request.

Approval parameters must be plain Go values that JSON can represent without
changing their meaning: nil, booleans, integers, `float64`, valid UTF-8
strings, and slices, arrays or string-keyed maps of those values. Convert
values such as `time.Time` and `[]byte` to strings first. Structs, pointers,
`float32`, `json.Number`, custom marshalers and cyclic values are rejected.

To authorize a different amount or destination, open a new approval request
and collect votes for that request's digest.

## Match expected errors with errors.Is

The tutorial verifies expected failures instead of ignoring them:

```go
func expectError(label string, err, target error) {
	if !errors.Is(err, target) {
		panic(fmt.Sprintf("%s: got %v, want %v", label, err, target))
	}
	fmt.Printf("%s: %v\n", label, target)
}
```

Gatekeeper wraps sentinel errors with request details. Use `errors.Is`
rather than comparing the complete error string. The helper prints the stable
sentinel text; the actual errors also contain the generated approval request
ID, which changes on every run.

If consumption unexpectedly succeeds, `err` is nil and `errors.Is` returns
false. If it fails for a different reason, such as `ErrApprovalClosed`, the
comparison also returns false. Both cases stop the tutorial instead of
printing the expected line and hiding a changed approval flow.

`GetApproval` returns the votes and current valid tally for a user interface.
Eligibility is live: if an approver loses `wire:approve`, that vote stops
counting. Consumption also re-checks Alice's sending access and every
approver's eligibility.


## Authorization and the business transaction

A successful `ConsumeApproval` closes the approval before your application performs the external side effect. If the transfer then fails, the same approval cannot be consumed again. Use an idempotency key in the business operation and record the approval ID with it so a retry can recover without executing the transfer twice.

Gatekeeper and an external business database do not share a transaction unless you deliberately build that integration. Do not perform the side effect first and consume afterward: two concurrent workers could both perform it before either consumes the approval.

## Common mistakes

- **Treating `NeedsApproval` as allow.** Only `Decision.Allowed()` authorizes an ordinary check.
- **Delegating the parent when only one child is needed.** Delegating `editor` would expose both read and update. Delegate the narrowest item that meets the need.
- **Assuming source revocation deletes delegation rows.** It disables them live. Revoke the delegation explicitly if later source grants must not reactivate it.
- **Rebuilding request parameters differently.** Approval matching includes the parameter digest. Preserve the original values and types.
- **Using an approval for repeated actions.** Create and approve a new request for each action.

## Try it

1. Change the assignment loop to retain the `Assignment` returned for the CFO,
   then pass its ID to `m.Revoke` before the first consume attempt. Consuming
   the original request now reports zero valid approvals. After the CEO votes,
   consume the original `req`, not `changed`, to see `ErrInsufficientApprovals`
   again, this time with one of the two required approvals.
2. Set `Redelegable: true` on Alice's delegation and let the consultant delegate
   `posts:read` to another user. The new user receives access only while both
   delegation links and Alice's source grant remain effective.
3. For a separate veto run, add `Veto: true` and change the CFO vote to `false`.
   Replace the subsequent CEO vote and consume assertions with `GetApproval`.
   The request status is `ApprovalRejected`. A consume attempt on that closed
   request returns `ErrApprovalClosed`.

Next: review the [application integration guide](../user-guide.md) for decision handling, revocation and audit guidance.
