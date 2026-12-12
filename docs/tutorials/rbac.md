# Tutorial: build a multi-tenant publishing policy

You have editors who can update any post and authors who can update only their own posts. A user can work for more than one tenant, and a grant for one tenant must not leak into another.

By the end of this tutorial you will have a program that models those rules, checks concrete requests and lists conditional access for an admin screen.

**Before you start:** you need Go 1.25.4 or newer and basic familiarity with Go functions and structs. The complete program is [`docs/code/rbac/main.go`](../code/rbac/main.go). It uses an in-memory store, so no database setup is needed.

## Run the complete program

From the root of a gatekeeper source checkout, run:

```console
$ go run ./docs/code/rbac
```

The sections below explain the program's policy, requests and output. You can edit the maintained copy to try the variations at the end.

## Define roles, permissions and their relationships

An **item** is either a role or a permission. A permission identifies an action in your application. A role is a reusable group of permissions. Adding a permission as a child of a role means that holding the role also holds that permission.

This part of `main.go` creates two roles and three permissions, then connects them:

```go
items := []gk.Item{
	{Name: "editor", Type: gk.RoleType},
	{Name: "author", Type: gk.RoleType},
	{Name: "posts:read", Type: gk.PermissionType},
	{Name: "posts:update", Type: gk.PermissionType},
	{Name: "posts:update-own", Type: gk.PermissionType, Rule: "is-author"},
}
for _, item := range items {
	_, err := m.CreateItem(ctx, item)
	must(err)
}

edges := [][2]string{
	{"editor", "posts:read"},
	{"editor", "posts:update"},
	{"author", "posts:read"},
	{"author", "posts:update-own"},
}
for _, edge := range edges {
	must(m.AddChild(ctx, edge[0], edge[1]))
}
```

`CreateItem` stores each definition. `AddChild(parent, child)` creates the grant relationship. The resulting hierarchy is:

```text
editor                   author
   |                        |
   +--> posts:read <--------+
   |                        |
   +--> posts:update        +--> posts:update-own
```

The `Rule` field on `posts:update-own` names the business rule that will distinguish Bob's posts from other users' posts. The other permissions have no rule, so their grants do not depend on request parameters.

Item names are application-defined strings. The `posts:update` spelling is a
naming convention, not syntax that gatekeeper parses.

The first loop creates every item before the second loop adds relationships.
Both ends of an edge must exist. Each `CreateItem` returns the stored item,
including timestamps assigned by the manager, but this program needs only the
error result. The loop stops through `must` if a name is invalid or already
exists rather than continuing with a partial policy.

The hierarchy is a directed acyclic graph. “Acyclic” means a chain of parent
and child links cannot loop back to its starting item. Gatekeeper rejects a
cycle because there would be no finite path to evaluate. A child can have two
parents, as `posts:read` does here; either role is enough to grant it.

`RoleType` and `PermissionType` distinguish the two kinds of item in stored
policy and lookup results. A role may contain roles or permissions. A
permission may contain permissions but not roles, which prevents a permission
grant from expanding into a broader role. An approval-protected permission
must be a leaf. In every case, holding the parent grants the child, not the
reverse.

Each pair in `edges` is a two-element array, so `edge[0]` is the parent and
`edge[1]` is the child. The literals correspond one-for-one with the arrows
in the diagram. `AddChild` returns only an error because the relationship has
no separate record that this program needs to retain.

The rule name is stored on `posts:update-own`, while its implementation is
registered in the next step. Keeping the reference in policy lets the same
ownership behavior run for every subject who reaches that permission.

## Add the ownership rule

A rule is Go code registered under a name. Gatekeeper calls it while evaluating a path that carries that name. Register the rule before creating an item that refers to it:

```go
must(m.RegisterRule("is-author", func(_ context.Context, rc gk.RuleContext) (bool, error) {
	return rc.Params["author"] == rc.Actor, nil
}))
```

`rc.Actor` is the subject being checked. `rc.Params` contains values from the request. When Bob checks his own post, the request supplies `author = "bob"`, so the comparison is `"bob" == "bob"` and the rule passes. When the post belongs to Alice, the comparison is `"alice" == "bob"` and the path is denied.

A missing `author` parameter produces `nil`. It does not match a non-empty actor, so this rule denies the path. A rule that returns an error, panics or is not registered fails the check closed; gatekeeper does not turn a rule failure into an allow.

Rules are not serialized into the store. Every process that shares a database must register the same rule names with compatible behavior at startup.

## Assign roles inside tenant domains

An assignment grants an item to a subject. Its domain limits where that grant applies:

```go
assignments := []gk.Assignment{
	{Subject: "alice", Item: "editor", Domain: "acme"},
	{Subject: "bob", Item: "author", Domain: "acme"},
	{Subject: "alice", Item: "editor", Domain: "globex"},
}
for _, assignment := range assignments {
	_, err := m.Assign(ctx, assignment)
	must(err)
}
```

Alice has two separate assignments because she works for Acme and Globex.
Bob's author assignment exists only for Acme. No assignment is needed for
every permission: the hierarchy connects each role to its permissions.

For Alice's Acme request, gatekeeper starts at `posts:update` and finds its
parent `editor`. Her Acme assignment supplies that parent, so the path grants
the permission. If the request domain is Globex, her Globex assignment also
works. Bob has no `editor` assignment in either domain, so neither of Alice's
assignments can contribute to his request.

`Assign` returns the stored assignment with a generated ID. This example does
not revoke anything, so it discards that record and checks only the error.

Use stable subject identifiers from your identity system in a real application. Display names and email addresses change; user IDs do not. The short names here make the output easier to read.

## Check concrete actions

A request names the subject, item and domain. Parameters are optional unless a rule or approval policy needs them. The program's `check` helper calls gatekeeper and prints the grant path when access is allowed:

```go
func check(ctx context.Context, m *gk.Manager, req gk.Request) {
	decision, err := m.Check(ctx, req)
	must(err)
	fmt.Printf("%s %s in %s: %s", req.Subject, req.Item, req.Domain, decision.Effect)
	if decision.Grant != nil {
		fmt.Printf(" via %s", strings.Join(decision.Grant.Path, " -> "))
	}
	fmt.Println()
}
```

Always handle `err` before using the decision. Gatekeeper returns a deny
decision with an error, so an unknown item or store failure cannot
accidentally grant access. The tutorial stops on unexpected errors with
`must`; an application should return an authorization failure or a server
error as appropriate.

The helper passes the request context through to the store and rules. It
prints `decision.Effect`, whose string values are `allow`, `deny` and
`needs-approval`. This policy has no approval-protected items, so its checks
produce only the first two effects.

On an allow, `decision.Grant` describes the path that produced the result.
`Path` starts with the assigned item and ends with the requested item. The
helper joins those names with arrows. On a deny, `Grant` is nil and the helper
prints only the effect; it does not invent a reason that gatekeeper did not
return.

The first four requests are:

```go
check(ctx, m, gk.Request{Subject: "alice", Item: "posts:update", Domain: "acme"})
check(ctx, m, gk.Request{Subject: "bob", Item: "posts:update", Domain: "acme"})
check(ctx, m, gk.Request{
	Subject: "bob", Item: "posts:update-own", Domain: "acme",
	Params: map[string]any{"author": "bob"},
})
check(ctx, m, gk.Request{
	Subject: "bob", Item: "posts:update-own", Domain: "acme",
	Params: map[string]any{"author": "alice"},
})
```

Alice's first request follows `editor -> posts:update`. Bob does not hold that role, so his request for unrestricted update is denied. His next two requests both have a path through `author -> posts:update-own`, but the rule passes only when the `author` parameter is Bob.

Run the program to see these decisions and the lookup described below:

```console
$ go run ./docs/code/rbac
alice posts:update in acme: allow via editor -> posts:update
bob posts:update in acme: deny
bob posts:update-own in acme: allow via author -> posts:update-own
bob posts:update-own in acme: deny
lookup bob: allow, conditional=true
```

The two `posts:update-own` lines differ only because the input parameters
differ. The grant path alone does not prove that a rule passed for a different
request; each `Check` evaluates the rule again.

Trace the four calls in order: Alice receives the first allow through her
role, Bob receives no unrestricted update grant, Bob's ownership comparison
passes for his own post, and that same comparison fails for Alice's post. The
last line comes from the lookup in the next section, not from a fifth check.

## List conditional access for an admin screen

An admin screen often needs to show that Bob can update his own posts even when the screen is displaying Alice's post. A normal lookup for Alice's post would omit Bob because the rule fails. `IncludeConditional` retains that entry and marks it as conditional:

```go
access, err := m.Subjects(ctx, "posts:update-own", "acme", gk.LookupOptions{
	Params:             map[string]any{"author": "alice"},
	IncludeConditional: true,
})
must(err)
for _, entry := range access {
	fmt.Printf("lookup %s: %s, conditional=%t\n", entry.Subject, entry.Effect, entry.Conditional)
}
```

`Subjects` finds subjects with assignments or delegations on the requested
item or its ancestors. In this policy, Bob is a candidate because his `author`
assignment is a parent of `posts:update-own`. Gatekeeper then evaluates each
candidate with the supplied lookup parameters.

The final output line is `lookup bob: allow, conditional=true`. It means Bob
has the grant path, but its rule did not pass for `author = "alice"`. The
`allow` effect describes the structural grant with rules ignored; the
`conditional` flag prevents it from being mistaken for the result of the
concrete check above. Do not treat a conditional lookup entry as authorization
to perform the action. Use `Check` with the action's actual parameters before
changing data.

Without `IncludeConditional`, this lookup returns no entries. With `author = "bob"`, it returns Bob with `conditional=false`.

## Common mistakes

- **Checking a role when you mean an action.** Ask for the permission your application is about to exercise, such as `posts:update`, not for a broad role such as `editor`.
- **Omitting the domain.** The empty string is the global domain, not an alias for the current tenant. Put the tenant ID in every non-global assignment and request.
- **Ignoring an error because a decision was returned.** The decision on error is deny for fail-closed handling, not a successful authorization result.
- **Using lookup results to change data.** Lookups are for screens and candidate filtering. Run `Check` for the concrete action.
- **Registering a rule in only one process.** Another process sharing the store fails closed when it reaches that rule.

## Try it

1. Change Alice's Globex assignment to Bob, then request `posts:update` as Bob in Globex. Predict an allow through `editor -> posts:update` before running it.
2. Remove `IncludeConditional: true` from the lookup. The lookup for Alice's post now returns no entries because Bob's ownership rule fails for those parameters.
3. Add a `posts:delete` permission and make it a child of `editor` only. Alice should receive it in both tenants, while Bob should not receive it in Acme.

Next: [delegate temporary access and require two-party approval](delegation-approval.md).
