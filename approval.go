package gatekeeper

import (
	"context"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"
	"unicode/utf8"
)

// ParamsDigest returns the canonical SHA-256 digest of request parameters
// that binds an approval to one specific action. Map keys are sorted, and
// nil and empty maps are equal.
//
// Only values that encode to JSON without loss are accepted: nil, bools,
// integers, float64, valid UTF-8 strings, and slices, arrays and
// string-keyed maps of those, nested at most 32 levels. Rejected, because
// each would let two different actions share one approval: structs and
// pointers (hidden fields), invalid UTF-8 (rewritten by the encoder),
// byte slices (encoded as base64 strings), json.Number (a string encoded
// as a number), float32 (rounded when encoded), custom marshalers, and
// cyclic values. Integers and floats with equal values digest the same.
func ParamsDigest(params map[string]any) (string, error) {
	if params == nil {
		params = map[string]any{}
	}
	if err := checkPlain(reflect.ValueOf(params), "params", 0); err != nil {
		return "", err
	}
	b, err := json.Marshal(params)
	if err != nil {
		return "", fmt.Errorf("%w: params are not JSON-serializable: %v", ErrInvalid, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// RequestApproval opens an approval request for req. The requester must
// hold the permission and the permission must have an approval policy;
// otherwise it fails with ErrDenied or ErrApprovalNotRequired.
func (m *Manager) RequestApproval(ctx context.Context, req Request) (ApprovalRequest, error) {
	dec, err := m.Check(ctx, req)
	if err != nil {
		return ApprovalRequest{}, err
	}
	switch dec.Effect {
	case Deny:
		return ApprovalRequest{}, fmt.Errorf("%q on %q: %w", req.Subject, req.Item, ErrDenied)
	case Allow:
		return ApprovalRequest{}, fmt.Errorf("%q: %w", req.Item, ErrApprovalNotRequired)
	}
	policy, err := m.policy(ctx, req.Item)
	if err != nil {
		return ApprovalRequest{}, err
	}
	digest, err := ParamsDigest(req.Params)
	if err != nil {
		return ApprovalRequest{}, err
	}
	now := m.clock()
	r := ApprovalRequest{
		ID: newID(), Requester: req.Subject, Permission: req.Item, Domain: req.Domain,
		ParamsDigest: digest, Status: ApprovalPending, CreatedAt: now, ExpiresAt: now.Add(policy.TTL),
	}
	if err := m.store.CreateApprovalRequest(m.auditCtx(ctx), r); err != nil {
		return ApprovalRequest{}, err
	}
	return r, nil
}

var (
	jsonMarshaler = reflect.TypeFor[json.Marshaler]()
	textMarshaler = reflect.TypeFor[encoding.TextMarshaler]()
	jsonNumber    = reflect.TypeFor[json.Number]()
)

const maxParamsDepth = 32

func checkPlain(v reflect.Value, path string, depth int) error {
	if depth > maxParamsDepth {
		return fmt.Errorf("%w: %s nested deeper than %d levels (or cyclic)", ErrInvalid, path, maxParamsDepth)
	}
	if v.IsValid() && v.Type() == jsonNumber {
		return fmt.Errorf("%w: %s is a json.Number; pass an int or float64", ErrInvalid, path)
	}
	if v.IsValid() && v.Kind() != reflect.Interface && (v.Type().Implements(jsonMarshaler) || v.Type().Implements(textMarshaler)) {
		return fmt.Errorf("%w: %s has custom marshaling type %s", ErrInvalid, path, v.Type())
	}
	switch v.Kind() {
	case reflect.Invalid, reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float64:
		return nil
	case reflect.Float32:
		return fmt.Errorf("%w: %s is float32; pass a float64", ErrInvalid, path)
	case reflect.String:
		if !utf8.ValidString(v.String()) {
			return fmt.Errorf("%w: %s is not valid UTF-8", ErrInvalid, path)
		}
		return nil
	case reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return checkPlain(v.Elem(), path, depth)
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			return fmt.Errorf("%w: %s is a byte slice; pass a string", ErrInvalid, path)
		}
		for i := 0; i < v.Len(); i++ {
			if err := checkPlain(v.Index(i), fmt.Sprintf("%s[%d]", path, i), depth+1); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		if kt := v.Type().Key(); kt.Kind() != reflect.String || kt.Implements(textMarshaler) {
			return fmt.Errorf("%w: %s has non-string keys", ErrInvalid, path)
		}
		it := v.MapRange()
		for it.Next() {
			k := it.Key().String()
			if !utf8.ValidString(k) {
				return fmt.Errorf("%w: key %q in %s is not valid UTF-8", ErrInvalid, k, path)
			}
			if err := checkPlain(it.Value(), path+"."+k, depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("%w: %s has unsupported type %s; use plain maps, slices and scalars", ErrInvalid, path, v.Type())
	}
}

func (m *Manager) policy(ctx context.Context, permission string) (ApprovalPolicy, error) {
	it, err := m.store.GetItem(ctx, permission)
	if err != nil {
		return ApprovalPolicy{}, err
	}
	if it.Approval == nil {
		return ApprovalPolicy{}, fmt.Errorf("%q: %w", permission, ErrApprovalNotRequired)
	}
	return *it.Approval, nil
}

// openRequest loads a request and checks it can still change.
func (m *Manager) openRequest(ctx context.Context, id string, now time.Time) (ApprovalRequest, error) {
	r, err := m.store.GetApprovalRequest(ctx, id)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if r.Status != ApprovalPending {
		return r, fmt.Errorf("request %q is %s: %w", id, r.Status, ErrApprovalClosed)
	}
	if !now.Before(r.ExpiresAt) {
		return r, fmt.Errorf("request %q expired at %s: %w", id, r.ExpiresAt.Format(time.RFC3339), ErrApprovalExpired)
	}
	return r, nil
}

// eligibleApprover returns the grant that makes approver eligible to vote
// on r right now. It fails with ErrSelfApproval or ErrNotApprover when they
// are not eligible, or with another error if the check itself failed.
//
// The approver's grant is searched with the requester excluded from every
// delegation chain, so neither a chain through the requester counts nor
// can the requester's own delegation hide a legitimate one.
func (m *Manager) eligibleApprover(ctx context.Context, r ApprovalRequest, p ApprovalPolicy, approver string) (*Grant, error) {
	if approver == r.Requester {
		return nil, ErrSelfApproval
	}
	req := Request{Subject: approver, Item: p.ApproverPermission, Domain: r.Domain}
	dec, err := m.decide(ctx, req, r.Requester)
	if err != nil {
		return nil, err
	}
	if dec.Effect != Allow {
		viaRequester, err := m.decide(ctx, req, "")
		if err != nil {
			return nil, err
		}
		if viaRequester.Effect == Allow {
			return nil, fmt.Errorf("%q holds %q only through the requester: %w", approver, p.ApproverPermission, ErrSelfApproval)
		}
		return nil, fmt.Errorf("%q lacks %q: %w", approver, p.ApproverPermission, ErrNotApprover)
	}
	if dec.Grant.Delegation != nil && !p.AllowDelegatedApprovers {
		return nil, fmt.Errorf("%q holds %q only by delegation: %w", approver, p.ApproverPermission, ErrNotApprover)
	}
	return dec.Grant, nil
}

func isIneligible(err error) bool {
	return errors.Is(err, ErrSelfApproval) || errors.Is(err, ErrNotApprover)
}

// Vote records approver's decision on a pending request. The approver must
// currently hold the policy's approver permission and must not be the
// requester, directly or through a delegation the requester made. With a
// veto policy, a rejection closes the request immediately.
func (m *Manager) Vote(ctx context.Context, requestID, approver string, approve bool, comment string) (ApprovalRequest, error) {
	if err := m.sync(ctx); err != nil {
		return ApprovalRequest{}, err
	}
	if err := validateName("approver", approver); err != nil {
		return ApprovalRequest{}, err
	}
	now := m.clock()
	r, err := m.openRequest(ctx, requestID, now)
	if err != nil {
		return r, err
	}
	p, err := m.policy(ctx, r.Permission)
	if err != nil {
		return r, err
	}
	if _, err := m.eligibleApprover(ctx, r, p, approver); err != nil {
		return r, err
	}
	if err := m.store.AddVote(m.auditCtx(ctx), Vote{RequestID: r.ID, Approver: approver, Approve: approve, Comment: comment, At: now}); err != nil {
		return r, err
	}
	if !approve && p.Veto {
		err := m.store.TransitionApprovalRequest(m.auditCtx(ctx), r.ID, ApprovalPending, ApprovalRejected, now)
		if errors.Is(err, ErrConflict) {
			return r, fmt.Errorf("request %q closed before the veto applied: %w", r.ID, ErrApprovalClosed)
		}
		if err != nil {
			return r, err
		}
		r.Status, r.ClosedAt = ApprovalRejected, now
	}
	return r, nil
}

// ApprovalState summarizes a request as of now.
type ApprovalState struct {
	Request ApprovalRequest
	Votes   []Vote
	// Approvals counts distinct root grantors among currently eligible
	// approvers who approved. Rejections counts the same for rejections.
	Approvals  int
	Rejections int
	Required   int
	Expired    bool
}

// tally counts eligible votes, once per root grantor, re-checking every
// approver's eligibility now.
func (m *Manager) tally(ctx context.Context, r ApprovalRequest, p ApprovalPolicy, votes []Vote) (approvals, rejections int, err error) {
	yes, no := map[string]bool{}, map[string]bool{}
	for _, v := range votes {
		g, err := m.eligibleApprover(ctx, r, p, v.Approver)
		if isIneligible(err) {
			continue
		}
		if err != nil {
			return 0, 0, err
		}
		if v.Approve {
			yes[g.Root().Holder] = true
		} else {
			no[g.Root().Holder] = true
		}
	}
	return len(yes), len(no), nil
}

// GetApproval returns a request with its votes and current tally.
func (m *Manager) GetApproval(ctx context.Context, requestID string) (ApprovalState, error) {
	if err := m.sync(ctx); err != nil {
		return ApprovalState{}, err
	}
	r, err := m.store.GetApprovalRequest(ctx, requestID)
	if err != nil {
		return ApprovalState{}, err
	}
	votes, err := m.store.Votes(ctx, requestID)
	if err != nil {
		return ApprovalState{}, err
	}
	st := ApprovalState{Request: r, Votes: votes, Expired: r.Status == ApprovalPending && !m.clock().Before(r.ExpiresAt)}
	p, err := m.policy(ctx, r.Permission)
	if errors.Is(err, ErrApprovalNotRequired) {
		return st, nil
	}
	if err != nil {
		return ApprovalState{}, err
	}
	st.Required = p.Required
	st.Approvals, st.Rejections, err = m.tally(ctx, r, p, votes)
	if err != nil {
		return ApprovalState{}, err
	}
	return st, nil
}

// ConsumeApproval authorizes req once using the approved request. req must
// match the request exactly (subject, permission, domain and params
// digest). Everything is re-evaluated now: the requester must still hold
// the permission and each approver must still be eligible. On success the
// request is atomically marked consumed, so concurrent callers cannot both
// succeed. If the permission no longer requires approval, the request is
// consumed and the plain Check result is returned.
func (m *Manager) ConsumeApproval(ctx context.Context, requestID string, req Request) (Decision, error) {
	if err := req.validate(); err != nil {
		return Decision{}, err
	}
	now := m.clock()
	r, err := m.openRequest(ctx, requestID, now)
	if err != nil {
		return Decision{}, err
	}
	digest, err := ParamsDigest(req.Params)
	if err != nil {
		return Decision{}, err
	}
	if req.Subject != r.Requester || req.Item != r.Permission || req.Domain != r.Domain || digest != r.ParamsDigest {
		return Decision{}, fmt.Errorf("request %q: %w", requestID, ErrApprovalMismatch)
	}
	dec, err := m.Check(ctx, req)
	if err != nil {
		return Decision{}, err
	}
	switch dec.Effect {
	case Deny:
		return Decision{}, fmt.Errorf("%q on %q: %w", req.Subject, req.Item, ErrDenied)
	case Allow:
		return m.consume(ctx, r.ID, dec, now)
	}
	p, err := m.policy(ctx, r.Permission)
	if err != nil {
		return Decision{}, err
	}
	votes, err := m.store.Votes(ctx, r.ID)
	if err != nil {
		return Decision{}, err
	}
	approvals, rejections, err := m.tally(ctx, r, p, votes)
	if err != nil {
		return Decision{}, err
	}
	if p.Veto && rejections > 0 {
		if err := m.store.TransitionApprovalRequest(m.auditCtx(ctx), r.ID, ApprovalPending, ApprovalRejected, now); err != nil && !errors.Is(err, ErrConflict) {
			return Decision{}, err
		}
		return Decision{}, fmt.Errorf("request %q: %w", r.ID, ErrApprovalRejected)
	}
	if approvals < p.Required {
		return Decision{}, fmt.Errorf("request %q has %d of %d: %w", r.ID, approvals, p.Required, ErrInsufficientApprovals)
	}
	return m.consume(ctx, r.ID, Decision{Effect: Allow, Grant: dec.Grant}, now)
}

func (m *Manager) consume(ctx context.Context, id string, dec Decision, now time.Time) (Decision, error) {
	err := m.store.TransitionApprovalRequest(m.auditCtx(ctx), id, ApprovalPending, ApprovalConsumed, now)
	if errors.Is(err, ErrConflict) {
		return Decision{}, fmt.Errorf("request %q: %w", id, ErrApprovalClosed)
	}
	if err != nil {
		return Decision{}, err
	}
	return dec, nil
}
