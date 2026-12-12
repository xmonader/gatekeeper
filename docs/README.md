# Gatekeeper documentation

Gatekeeper answers one question for an application: may this subject perform this action in this tenant right now? It stores the policy, evaluates the grants and rules, and returns a decision your application enforces.

## Start here

1. Follow the [installation and quick start](../README.md#quick-start) to create a manager and make your first check.
2. Build a [multi-tenant publishing policy](tutorials/rbac.md). This tutorial covers roles, permissions, domains, business rules and access lookups.
3. Add [temporary delegation and two-party approval](tutorials/delegation-approval.md). This tutorial covers revocation, exact-request binding and single-use approvals.

Both tutorials have complete programs under [`docs/code`](code/). Run them from the repository root:

```console
$ go run ./docs/code/rbac
$ go run ./docs/code/delegation-approval
```

The programs use `memstore`, so they do not create files or need a database server. The backend guide explains how to move to SQLite or PostgreSQL.

## Guides

- [Application integration](user-guide.md): model your policy, handle decisions and errors, manage grants, use audit history and authorize side effects safely.
- [Backends and operations](backends-and-operations.md): choose a store, configure caching, deploy rule changes, migrate schemas and plan backups and retention.
- [README reference](../README.md): detailed behavior for rules, explicit denies, approvals, audit records, caching, reverse lookups and backend APIs.

## The authorization model

Gatekeeper has two kinds of **items**. A role groups permissions, and a permission names an action your application understands. A parent item grants every item below it.

```text
subject "alice"
    |
    | assignment in domain "acme"
    v
role "editor"
    |
    +--> permission "posts:read"
    |
    +--> permission "posts:update"
```

An **assignment** connects a subject to an item in a domain. A **domain** isolates one tenant's grants from another's. The empty domain, `gatekeeper.GlobalDomain`, is special: a grant there applies in every domain.

A request contains the subject, requested item, domain and optional parameters. Rules use those parameters for facts that are not stored in gatekeeper, such as whether the subject authored a post.

```text
subject + item + domain + params
                |
                v
        gatekeeper Manager
        |       |        |
     store    rules    clock
                |
                v
     allow / deny / needs-approval
```

Gatekeeper does not know what a post, wire transfer or HTTP route is. Your application supplies the item name and parameters, receives the decision, and performs or rejects the action.

## Guarantees to rely on

- Every error from `Check` comes with a deny decision. Handle the error before performing the action.
- An explicit deny beats every allow, including delegated access and approved requests.
- Time windows are evaluated when a request is checked, not by a cleanup job.
- Delegation is live. Losing the delegator's grant removes access below it.
- Approval is bound to one subject, permission, domain and parameter digest, and can be consumed once.
- Lookups run the same decision evaluation as `Check`. With `IncludeConditional` off, they do not return access that a check would deny; conditional entries describe potential access and are not authorization.
- Policy and approval state changes are audited in the same store transaction as the change. Access checks and audit pruning do not create audit events.
