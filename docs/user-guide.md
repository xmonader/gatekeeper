# Application integration guide

This guide covers the choices an application makes around gatekeeper. For API examples, start with the [tutorials](README.md#start-here). For detailed policy semantics, use the [README reference](../README.md).

## Model the policy around actions

Start with the actions your application performs, then name a permission for each action. Group permissions into roles only when the same set is assigned repeatedly.

A useful naming scheme is `resource:action`, such as `posts:update` or `billing:refund`. Gatekeeper treats names as opaque strings; consistency comes from your application. Keep names stable because items, assignments, delegations and audit history refer to them.

Use stable, unique subject IDs from your identity provider. Include a type prefix if IDs can overlap, such as `user:42` and `service:reporting`. Gatekeeper does not authenticate users and does not validate that a subject exists in your identity system.

Use one domain per tenant. A named-domain grant applies only in exactly that domain. The empty domain is global and applies everywhere, so do not leave `Domain` empty when you mean a tenant.

## Own the manager lifecycle

`gatekeeper.Manager` is safe for concurrent use. Create it during application startup, register every rule, and share it across request handlers. Use a store that matches your deployment; see [Backends and operations](backends-and-operations.md).

Pass the request context into manager calls. Cancellation and deadlines then reach store operations and rule evaluation. Put a deadline on reverse lookups when they can cover many candidates.

Register the same rules in every process that uses a shared store. A rule is executable Go code, not data stored with the item. An unregistered rule, a rule error or a panic fails the decision closed.

## Enforce the decision at the action boundary

Call `Check` immediately before the protected operation, using the current subject, permission, tenant and action parameters.

| Result | Application behavior |
|---|---|
| `Allow` | Perform the action once. Inspect `Decision.Grant` when you need to log or display the grant path. |
| `Deny` | Reject the action. A deny with no error means no applicable allow exists or an explicit deny applies. |
| `NeedsApproval` | Start or resume the approval flow. Do not perform the action yet. |
| Any error | Do not perform the action. Return or log the error according to its type. |

`Decision.Allowed()` is true only for `Allow`. It is false for both `Deny` and `NeedsApproval`.

Gatekeeper fails closed: an error always comes with a deny decision. Still check the error explicitly. It distinguishes an ordinary lack of access from a missing item, unavailable database or broken rule, and those failures need different observability and user responses.

An unknown item returns `ErrNotFound`. Treat unexpected not-found errors during authorization as possible policy deployment bugs or typos, not as proof that the user has no role.

## Supply facts through request parameters

Rules receive `Request.Params`. Use them for facts about the specific action, such as a resource owner, amount or source IP. The application must load those facts from a trusted source; do not accept an `author` or `approved` field from a client and assume it is true.

`RuleContext.Actor` is the requesting subject. `RuleContext.Holder` is the subject whose grant is being evaluated, and differs inside a delegation chain. `RuleContext.Now` is the manager clock for that decision.

For an ordinary rule, any Go values that your rule understands can be passed in memory. Approval-protected requests are stricter because gatekeeper hashes the parameters. Use only nil, booleans, integers, `float64`, valid UTF-8 strings, and slices, arrays or string-keyed maps of those values. Convert timestamps, byte slices and domain structs to an explicit canonical representation first.

Keep parameter names and types stable across deploys. Changing `amount` from an integer to a string changes the approval digest. A value rejected by `ParamsDigest` returns `ErrInvalid`.

## Manage grants and revocation

Create items before adding hierarchy edges or assignments. `Assign` and `Delegate` return records containing generated IDs. Store those IDs in your admin workflow so you can revoke the exact grant later.

- `Revoke` removes an assignment by ID.
- `RevokeDelegation` removes a delegation by ID.
- `RemoveChild` removes one hierarchy relationship.
- `RemoveItem` deletes an item and cascades through its relationships and dependent records.

An assignment or delegation window is `[NotBefore, NotAfter)`. A zero bound is open-ended. At exactly `NotAfter`, access is denied. Expired records can remain in the store without granting access; revoke or prune them according to your administrative needs.

Revoking a delegator's source assignment disables dependent delegations immediately, but does not delete their rows. A later delegable source grant can reactivate a delegation whose window is still open. Revoke the delegation as well when that would be unwanted.

Use `Deny: true` for an explicit suspension or exception. A deny covers the assigned item and all descendants, beats every allow and cannot be delegable. It is useful when a broad role remains necessary but one action or one tenant must be blocked.

## Use lookups for screens, not enforcement

`Subjects` answers “who can use this item in this domain?” `Permissions` answers “what does this subject hold here?” `Filter` evaluates a request against a slice of candidate parameter maps and returns one boolean per candidate.

Every returned access is confirmed through the decision evaluator. This makes lookups suitable for admin screens and filtered lists, but it also means their cost grows with the number of candidates and hierarchy paths.

`LookupOptions.IncludeConditional` adds entries whose rule currently fails but whose structural grant exists. These entries have `Conditional: true`. They explain potential access, such as “edit own posts”; they do not authorize the displayed action. Run `Check` with the real parameters before changing data.

Lookup results are not a transactional snapshot. Concurrent policy changes may or may not appear in one result set.

## Record actors and read audit history

Add an actor to the context with `gatekeeper.WithActor(ctx, actorID)` before administrative writes. The audit entry then records who changed the policy as well as the subject and item affected by the change.

Audit records cover state changes: items, hierarchy edges, assignments, delegations, approval requests, votes and approval transitions. They do not record every `Check`, so add application-level decision logging where your compliance requirements need it.

`ListAudit` returns entries in ascending sequence order. Page with `AfterSeq` set to the last sequence from the previous page. A page contains at most 1000 entries. Filters can also select subject, item, action and a time range.

Deleting an item does not delete its audit history. Use `PruneAudit` for a documented retention policy, and export records first if they must be archived. Sequence numbers are not reused after pruning.

The audit log is not hash-chained. Restrict direct database write access if tamper resistance matters.

## Handle operational errors deliberately

Match sentinel errors with `errors.Is`; gatekeeper wraps them with context.

| Error | Typical response |
|---|---|
| `ErrNotFound` | Check that policy objects and IDs exist; investigate unexpected authorization-policy gaps. |
| `ErrExists` | Load the existing object or make the administrative operation idempotent. |
| `ErrInvalid` | Fix names, windows, deny settings or parameter values before retrying. |
| `ErrConflict` | Re-read current state and retry only when the operation is safe to repeat. |
| `ErrUnknownRule` | Deploy and register the missing rule in every process. |
| `ErrNotDelegable` | The source grant is absent, expired, denied or not delegable. |
| `ErrDenied` | The approval requester no longer holds the protected permission. |
| `ErrNotApprover`, `ErrSelfApproval` | Reject the vote; show current eligibility if appropriate. |
| `ErrInsufficientApprovals` | Keep the request pending and collect more valid votes. |
| `ErrApprovalMismatch` | Reconstruct the original request or open a new approval for changed parameters. |
| `ErrApprovalExpired`, `ErrApprovalClosed`, `ErrApprovalRejected` | Do not perform the action; open a new request when business rules allow it. |

Do not automatically retry every store error. Retry only transient failures with backoff, and make sure the surrounding business operation is idempotent.

## Coordinate authorization with side effects

A normal `Check` is a point-in-time decision, not a lock on the policy. A grant can be revoked immediately after an allow. When revocation and the side effect must be atomic, enforce both inside one application-controlled transaction or use a short-lived approval workflow with idempotent side effects.

For approvals, consume before the protected action so concurrent workers cannot both obtain the one allowed consumption. Record the approval ID and a business idempotency key. If the action fails after consumption, reconcile it operationally; the consumed approval cannot be replayed.

## Production checklist

- Use immutable subject and tenant IDs, and keep the global domain empty only by deliberate choice.
- Check the narrowest permission at the point where the action occurs.
- Handle errors and `NeedsApproval` separately from allow.
- Load rule parameters from trusted application data.
- Register compatible rules in every process before serving checks.
- Choose cache staleness according to the revocation delay you can accept.
- Store assignment, delegation and approval IDs with the relevant business workflow.
- Make protected side effects idempotent and record approval IDs.
- Set context deadlines on checks that reach a database and on large lookups.
- Audit administrative actors, restrict direct database writes and define audit retention.
- Test deny, expiry, revocation, rule failure and concurrent approval consumption, not only allow paths.
