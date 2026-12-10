package gatekeeper

import (
	"context"
	"fmt"
	"time"
)

// RuleContext is what a rule sees during an access check.
type RuleContext struct {
	// Actor is the subject the check is for.
	Actor string
	// Holder is the subject whose grant is being evaluated. It differs from
	// Actor when evaluating a delegator's grant in a delegation chain.
	Holder string
	// Item is the item the rule is attached to, or for an assignment rule,
	// the assigned item.
	Item   string
	Domain string
	Params map[string]any
	// Assignment is set when the rule is attached to an assignment.
	Assignment *Assignment
	Now        time.Time
}

// RuleFunc is a business rule. Returning false denies the path through the
// item or assignment it guards; returning an error fails the whole check.
type RuleFunc func(ctx context.Context, rc RuleContext) (bool, error)

// RegisterRule makes fn available under name. Rules are code, so every
// process using a shared store must register the same rules at startup;
// a check that meets an unregistered rule fails with ErrUnknownRule.
func (m *Manager) RegisterRule(name string, fn RuleFunc) error {
	if err := validateName("rule name", name); err != nil {
		return err
	}
	if fn == nil {
		return fmt.Errorf("%w: rule %q is nil", ErrInvalid, name)
	}
	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()
	if _, ok := m.rules[name]; ok {
		return fmt.Errorf("rule %q: %w", name, ErrExists)
	}
	m.rules[name] = fn
	return nil
}

func (m *Manager) rule(name string) (RuleFunc, error) {
	m.rulesMu.RLock()
	defer m.rulesMu.RUnlock()
	fn, ok := m.rules[name]
	if !ok {
		return nil, fmt.Errorf("rule %q: %w", name, ErrUnknownRule)
	}
	return fn, nil
}

// requireRule validates that an optional rule reference is registered.
func (m *Manager) requireRule(name string) error {
	if name == "" {
		return nil
	}
	_, err := m.rule(name)
	return err
}

// runRule executes a rule, converting a panic into an error so a buggy
// rule fails the check closed instead of crashing the caller.
func runRule(ctx context.Context, name string, fn RuleFunc, rc RuleContext) (ok bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			ok, err = false, fmt.Errorf("gatekeeper: rule %q panicked: %v", name, r)
		}
	}()
	ok, err = fn(ctx, rc)
	if err != nil {
		return false, fmt.Errorf("rule %q: %w", name, err)
	}
	return ok, nil
}
