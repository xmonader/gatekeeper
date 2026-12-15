// Package memstore is an in-memory gatekeeper.Store. It is the reference
// implementation and suits tests, single-process services and caches that
// are rebuilt at startup. All state is lost when the process exits.
package memstore

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	gk "github.com/xmonader/gatekeeper"
)

type set map[string]struct{}

func (s set) sorted() []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Store is safe for concurrent use. The zero value is not usable; call New.
type Store struct {
	mu sync.RWMutex

	items    map[string]gk.Item
	children map[string]set
	parents  map[string]set

	assignments map[string]gk.Assignment
	asgBySubj   map[string]set
	asgByItem   map[string]set

	delegations map[string]gk.Delegation
	delByTo     map[string]set
	delByFrom   map[string]set
	delByItem   map[string]set

	requests map[string]gk.ApprovalRequest
	votes    map[string][]gk.Vote

	audit   []gk.AuditEntry // ascending by Seq
	auditHi uint64          // highest Seq ever issued; survives PruneAudit
}

var _ gk.Store = (*Store)(nil)

// New returns an empty store.
func New() *Store {
	return &Store{
		items:       map[string]gk.Item{},
		children:    map[string]set{},
		parents:     map[string]set{},
		assignments: map[string]gk.Assignment{},
		asgBySubj:   map[string]set{},
		asgByItem:   map[string]set{},
		delegations: map[string]gk.Delegation{},
		delByTo:     map[string]set{},
		delByFrom:   map[string]set{},
		delByItem:   map[string]set{},
		requests:    map[string]gk.ApprovalRequest{},
		votes:       map[string][]gk.Vote{},
	}
}

func copyItem(it gk.Item) gk.Item {
	if it.Approval != nil {
		p := *it.Approval
		it.Approval = &p
	}
	return it
}

func addTo(idx map[string]set, key, val string) {
	s, ok := idx[key]
	if !ok {
		s = set{}
		idx[key] = s
	}
	s[val] = struct{}{}
}

func delFrom(idx map[string]set, key, val string) {
	if s, ok := idx[key]; ok {
		delete(s, val)
		if len(s) == 0 {
			delete(idx, key)
		}
	}
}

func (s *Store) CreateItem(ctx context.Context, it gk.Item) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[it.Name]; ok {
		return fmt.Errorf("item %q: %w", it.Name, gk.ErrExists)
	}
	e, err := gk.NewAuditEntry(ctx, gk.AuditItemCreate, "", it.Name, "", it)
	if err != nil {
		return err
	}
	s.items[it.Name] = copyItem(it)
	s.appendAudit(e)
	return nil
}

func (s *Store) UpdateItem(ctx context.Context, it gk.Item) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	before, ok := s.items[it.Name]
	if !ok {
		return fmt.Errorf("item %q: %w", it.Name, gk.ErrNotFound)
	}
	if err := gk.ValidateItemUpdate(before, it, len(s.children[it.Name]) > 0); err != nil {
		return err
	}
	e, err := gk.NewAuditEntry(ctx, gk.AuditItemUpdate, "", it.Name, "", gk.ItemUpdateDetail{Before: before, After: it})
	if err != nil {
		return err
	}
	s.items[it.Name] = copyItem(it)
	s.appendAudit(e)
	return nil
}

func (s *Store) GetItem(_ context.Context, name string) (gk.Item, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	it, ok := s.items[name]
	if !ok {
		return gk.Item{}, fmt.Errorf("item %q: %w", name, gk.ErrNotFound)
	}
	return copyItem(it), nil
}

func (s *Store) DeleteItem(ctx context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	it, ok := s.items[name]
	if !ok {
		return fmt.Errorf("item %q: %w", name, gk.ErrNotFound)
	}
	cascade := gk.CascadeCounts{Edges: len(s.children[name]) + len(s.parents[name])}
	for _, a := range s.assignments {
		if a.Item == name {
			cascade.Assignments++
		}
	}
	for _, d := range s.delegations {
		if d.Item == name {
			cascade.Delegations++
		}
	}
	for _, r := range s.requests {
		if r.Permission == name {
			cascade.ApprovalRequests++
		}
	}
	e, err := gk.NewAuditEntry(ctx, gk.AuditItemDelete, "", name, "", gk.ItemDeleteDetail{Item: it, Cascaded: cascade})
	if err != nil {
		return err
	}
	delete(s.items, name)
	for c := range s.children[name] {
		delFrom(s.parents, c, name)
	}
	for p := range s.parents[name] {
		delFrom(s.children, p, name)
	}
	delete(s.children, name)
	delete(s.parents, name)
	for id, a := range s.assignments {
		if a.Item == name {
			s.deleteAssignmentLocked(id)
		}
	}
	for id, d := range s.delegations {
		if d.Item == name {
			s.deleteDelegationLocked(id)
		}
	}
	for id, r := range s.requests {
		if r.Permission == name {
			delete(s.requests, id)
			delete(s.votes, id)
		}
	}
	s.appendAudit(e)
	return nil
}

func (s *Store) ListItems(_ context.Context) ([]gk.Item, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]gk.Item, 0, len(s.items))
	for _, it := range s.items {
		out = append(out, copyItem(it))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// reachable reports whether to is a descendant of (or equal to) from.
func (s *Store) reachable(from, to string) bool {
	stack := []string{from}
	seen := set{}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == to {
			return true
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		for c := range s.children[n] {
			stack = append(stack, c)
		}
	}
	return false
}

func (s *Store) AddChild(ctx context.Context, parent, child string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range []string{parent, child} {
		if _, ok := s.items[n]; !ok {
			return fmt.Errorf("item %q: %w", n, gk.ErrNotFound)
		}
	}
	if err := gk.ValidateEdge(s.items[parent], s.items[child]); err != nil {
		return err
	}
	if _, ok := s.children[parent][child]; ok {
		return fmt.Errorf("edge %q -> %q: %w", parent, child, gk.ErrExists)
	}
	if s.reachable(child, parent) {
		return fmt.Errorf("edge %q -> %q: %w", parent, child, gk.ErrCycle)
	}
	e, err := gk.NewAuditEntry(ctx, gk.AuditEdgeAdd, "", parent, "", gk.EdgeDetail{Parent: parent, Child: child})
	if err != nil {
		return err
	}
	addTo(s.children, parent, child)
	addTo(s.parents, child, parent)
	s.appendAudit(e)
	return nil
}

func (s *Store) RemoveChild(ctx context.Context, parent, child string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.children[parent][child]; !ok {
		return fmt.Errorf("edge %q -> %q: %w", parent, child, gk.ErrNotFound)
	}
	e, err := gk.NewAuditEntry(ctx, gk.AuditEdgeRemove, "", parent, "", gk.EdgeDetail{Parent: parent, Child: child})
	if err != nil {
		return err
	}
	delFrom(s.children, parent, child)
	delFrom(s.parents, child, parent)
	s.appendAudit(e)
	return nil
}

func (s *Store) Children(_ context.Context, name string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.children[name].sorted(), nil
}

func (s *Store) Parents(_ context.Context, name string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.parents[name].sorted(), nil
}

func sortAssignments(as []gk.Assignment) {
	sort.Slice(as, func(i, j int) bool {
		if !as[i].CreatedAt.Equal(as[j].CreatedAt) {
			return as[i].CreatedAt.Before(as[j].CreatedAt)
		}
		return as[i].ID < as[j].ID
	})
}

func sortDelegations(ds []gk.Delegation) {
	sort.Slice(ds, func(i, j int) bool {
		if !ds[i].CreatedAt.Equal(ds[j].CreatedAt) {
			return ds[i].CreatedAt.Before(ds[j].CreatedAt)
		}
		return ds[i].ID < ds[j].ID
	})
}

func (s *Store) CreateAssignment(ctx context.Context, a gk.Assignment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[a.Item]; !ok {
		return fmt.Errorf("item %q: %w", a.Item, gk.ErrNotFound)
	}
	if _, ok := s.assignments[a.ID]; ok {
		return fmt.Errorf("assignment %q: %w", a.ID, gk.ErrExists)
	}
	e, err := gk.NewAuditEntry(ctx, gk.AuditAssignmentCreate, a.Subject, a.Item, a.Domain, a)
	if err != nil {
		return err
	}
	s.assignments[a.ID] = a
	addTo(s.asgBySubj, a.Subject, a.ID)
	addTo(s.asgByItem, a.Item, a.ID)
	s.appendAudit(e)
	return nil
}

func (s *Store) GetAssignment(_ context.Context, id string) (gk.Assignment, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.assignments[id]
	if !ok {
		return gk.Assignment{}, fmt.Errorf("assignment %q: %w", id, gk.ErrNotFound)
	}
	return a, nil
}

func (s *Store) deleteAssignmentLocked(id string) {
	a := s.assignments[id]
	delete(s.assignments, id)
	delFrom(s.asgBySubj, a.Subject, id)
	delFrom(s.asgByItem, a.Item, id)
}

func (s *Store) DeleteAssignment(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.assignments[id]
	if !ok {
		return fmt.Errorf("assignment %q: %w", id, gk.ErrNotFound)
	}
	e, err := gk.NewAuditEntry(ctx, gk.AuditAssignmentDelete, a.Subject, a.Item, a.Domain, a)
	if err != nil {
		return err
	}
	s.deleteAssignmentLocked(id)
	s.appendAudit(e)
	return nil
}

func (s *Store) AssignmentsBySubject(_ context.Context, subject string) ([]gk.Assignment, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]gk.Assignment, 0, len(s.asgBySubj[subject]))
	for id := range s.asgBySubj[subject] {
		out = append(out, s.assignments[id])
	}
	sortAssignments(out)
	return out, nil
}

func (s *Store) ListAssignments(_ context.Context) ([]gk.Assignment, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]gk.Assignment, 0, len(s.assignments))
	for _, a := range s.assignments {
		out = append(out, a)
	}
	sortAssignments(out)
	return out, nil
}

func (s *Store) CreateDelegation(ctx context.Context, d gk.Delegation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[d.Item]; !ok {
		return fmt.Errorf("item %q: %w", d.Item, gk.ErrNotFound)
	}
	if _, ok := s.delegations[d.ID]; ok {
		return fmt.Errorf("delegation %q: %w", d.ID, gk.ErrExists)
	}
	e, err := gk.NewAuditEntry(ctx, gk.AuditDelegationCreate, d.Delegate, d.Item, d.Domain, d)
	if err != nil {
		return err
	}
	s.delegations[d.ID] = d
	addTo(s.delByTo, d.Delegate, d.ID)
	addTo(s.delByFrom, d.Delegator, d.ID)
	addTo(s.delByItem, d.Item, d.ID)
	s.appendAudit(e)
	return nil
}

func (s *Store) GetDelegation(_ context.Context, id string) (gk.Delegation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.delegations[id]
	if !ok {
		return gk.Delegation{}, fmt.Errorf("delegation %q: %w", id, gk.ErrNotFound)
	}
	return d, nil
}

func (s *Store) deleteDelegationLocked(id string) {
	d := s.delegations[id]
	delete(s.delegations, id)
	delFrom(s.delByTo, d.Delegate, id)
	delFrom(s.delByFrom, d.Delegator, id)
	delFrom(s.delByItem, d.Item, id)
}

func (s *Store) DeleteDelegation(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.delegations[id]
	if !ok {
		return fmt.Errorf("delegation %q: %w", id, gk.ErrNotFound)
	}
	e, err := gk.NewAuditEntry(ctx, gk.AuditDelegationDelete, d.Delegate, d.Item, d.Domain, d)
	if err != nil {
		return err
	}
	s.deleteDelegationLocked(id)
	s.appendAudit(e)
	return nil
}

func (s *Store) delegationsIn(idx set) []gk.Delegation {
	out := make([]gk.Delegation, 0, len(idx))
	for id := range idx {
		out = append(out, s.delegations[id])
	}
	sortDelegations(out)
	return out
}

func (s *Store) DelegationsTo(_ context.Context, delegate string) ([]gk.Delegation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.delegationsIn(s.delByTo[delegate]), nil
}

func (s *Store) DelegationsFrom(_ context.Context, delegator string) ([]gk.Delegation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.delegationsIn(s.delByFrom[delegator]), nil
}

func (s *Store) ListDelegations(_ context.Context) ([]gk.Delegation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]gk.Delegation, 0, len(s.delegations))
	for _, d := range s.delegations {
		out = append(out, d)
	}
	sortDelegations(out)
	return out, nil
}

func (s *Store) CreateApprovalRequest(ctx context.Context, r gk.ApprovalRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[r.Permission]; !ok {
		return fmt.Errorf("item %q: %w", r.Permission, gk.ErrNotFound)
	}
	if _, ok := s.requests[r.ID]; ok {
		return fmt.Errorf("approval request %q: %w", r.ID, gk.ErrExists)
	}
	e, err := gk.NewAuditEntry(ctx, gk.AuditApprovalRequest, r.Requester, r.Permission, r.Domain, r)
	if err != nil {
		return err
	}
	s.requests[r.ID] = r
	s.appendAudit(e)
	return nil
}

func (s *Store) GetApprovalRequest(_ context.Context, id string) (gk.ApprovalRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.requests[id]
	if !ok {
		return gk.ApprovalRequest{}, fmt.Errorf("approval request %q: %w", id, gk.ErrNotFound)
	}
	return r, nil
}

func (s *Store) AddVote(ctx context.Context, v gk.Vote) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.requests[v.RequestID]
	if !ok {
		return fmt.Errorf("approval request %q: %w", v.RequestID, gk.ErrNotFound)
	}
	for _, existing := range s.votes[v.RequestID] {
		if existing.Approver == v.Approver {
			return fmt.Errorf("vote by %q: %w", v.Approver, gk.ErrExists)
		}
	}
	e, err := gk.NewAuditEntry(ctx, gk.AuditApprovalVote, v.Approver, req.Permission, req.Domain,
		gk.VoteDetail{Vote: v, Permission: req.Permission})
	if err != nil {
		return err
	}
	s.votes[v.RequestID] = append(s.votes[v.RequestID], v)
	s.appendAudit(e)
	return nil
}

func (s *Store) Votes(_ context.Context, requestID string) ([]gk.Vote, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := append([]gk.Vote(nil), s.votes[requestID]...)
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].At.Equal(out[j].At) {
			return out[i].At.Before(out[j].At)
		}
		return out[i].Approver < out[j].Approver
	})
	return out, nil
}

func (s *Store) TransitionApprovalRequest(ctx context.Context, id string, from, to gk.ApprovalStatus, closedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[id]
	if !ok {
		return fmt.Errorf("approval request %q: %w", id, gk.ErrNotFound)
	}
	if r.Status != from {
		return fmt.Errorf("approval request %q is %s, not %s: %w", id, r.Status, from, gk.ErrConflict)
	}
	e, err := gk.NewAuditEntry(ctx, gk.TransitionAction(to), r.Requester, r.Permission, r.Domain,
		gk.TransitionDetail{RequestID: id, From: from.String(), To: to.String(), ClosedAt: closedAt})
	if err != nil {
		return err
	}
	r.Status = to
	r.ClosedAt = closedAt
	s.requests[id] = r
	s.appendAudit(e)
	return nil
}

// appendAudit assigns the next Seq and stores e. The caller holds s.mu and
// has already applied the mutation e describes.
func (s *Store) appendAudit(e gk.AuditEntry) {
	s.auditHi++
	e.Seq = s.auditHi
	s.audit = append(s.audit, e)
}

func (s *Store) ListAudit(_ context.Context, f gk.AuditFilter) ([]gk.AuditEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	limit := f.ClampedLimit()
	i := sort.Search(len(s.audit), func(i int) bool { return s.audit[i].Seq > f.AfterSeq })
	out := []gk.AuditEntry{}
	for ; i < len(s.audit) && len(out) < limit; i++ {
		if e := s.audit[i]; f.Matches(e) {
			e.Detail = append([]byte(nil), e.Detail...)
			out = append(out, e)
		}
	}
	return out, nil
}

func (s *Store) LatestAuditSeq(_ context.Context) (uint64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.auditHi, nil
}

func (s *Store) PruneAudit(_ context.Context, before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := make([]gk.AuditEntry, 0, len(s.audit))
	for _, e := range s.audit {
		if !e.At.Before(before) {
			kept = append(kept, e)
		}
	}
	n := len(s.audit) - len(kept)
	s.audit = kept
	return n, nil
}

func (s *Store) AssignmentsByItem(_ context.Context, item string) ([]gk.Assignment, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]gk.Assignment, 0, len(s.asgByItem[item]))
	for id := range s.asgByItem[item] {
		out = append(out, s.assignments[id])
	}
	sortAssignments(out)
	return out, nil
}

func (s *Store) DelegationsByItem(_ context.Context, item string) ([]gk.Delegation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.delegationsIn(s.delByItem[item]), nil
}
